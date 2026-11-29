#!/usr/bin/env python3
"""Re-check a post's source notes from inside the guest and attest the report (README.md).

review.py --out DIR --work DIR [--attest]

For every URL in claims.json: fetch over TLS, following redirects by hand, and record each hop's time, status,
peer address, TLS version and the SHA-256 of every certificate in the verified chain, plus the SHA-256 of the final
body. X posts are also fetched from the public syndication endpoint and GitHub blob pages as raw files. Each quote is
searched in the note's own bodies first, then in every body fetched for the post; PDF bodies are searched as text
(pypdf). The OpenRouter scripts at the pinned safehivemind/blogs commit are run unmodified on the pinned archive and on
pages fetched live, the figures they give are set next to the published ones in published.json, and the model counts
of named providers are read from OpenRouter's per-model endpoints API.
Time comes from three sources: the guest clock (set by the host), the HTTP Date headers of TLS-verified responses, and
signed Roughtime replies at the start and the end, whose nonces commit to the inputs and to the report so far.
With --attest, /v1/Attest binds sha256(report) || sha256(summary) as report_data.
"""
import argparse
import base64
import csv
import email.utils
import gzip
import hashlib
import html
import http.client
import io
import json
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from urllib.parse import urljoin, urlsplit

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE / 'pypdf-7.1.0-py3-none-any.whl')]
import roughtime  # noqa: E402
UA = 'sources-reviewer/1'
TIMEOUT = 30
MAX_BODY = 32 << 20
MAX_HOPS = 10
HOST_GAP_S = {'openrouter.ai': 0.3}
DEFAULT_GAP_S = 1.0
ROUGHTIME_ATTEMPTS = 3
CONTEXT_CHARS = 160
KEEP_HEADERS = ('Content-Type', 'Content-Length', 'Date', 'Last-Modified', 'ETag', 'Location', 'Server', 'Age')
X_STATUS = re.compile(r'^https://(?:x|twitter)\.com/[^/]+/status/(\d+)')
SYNDICATION = 'https://cdn.syndication.twimg.com/tweet-result?id=%s&lang=en&token=a'
GITHUB_BLOB = re.compile(r'^https://github\.com/([^/]+)/([^/]+)/blob/([^/]+)/([^?#]+)')
QUOTES = str.maketrans({'‘': "'", '’': "'", '‛': "'", '′': "'", '“': '"', '”': '"',
                        '„': '"', '″': '"', ' ': ' ', ' ': ' ', ' ': ' ', '­': None})
CTX = ssl.create_default_context()
last_hit = {}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def stamp():
    t = time.time()
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(t)) + '.%03dZ' % (int(t * 1000) % 1000)


def canon(v):
    return json.dumps(v, sort_keys=True, indent=1, ensure_ascii=False).encode() + b'\n'


def request(url):
    u = urlsplit(url)
    gap = last_hit.get(u.hostname, 0) + HOST_GAP_S.get(u.hostname, DEFAULT_GAP_S) - time.monotonic()
    if gap > 0:
        time.sleep(gap)
    last_hit[u.hostname] = time.monotonic()
    rec = {'url': url, 'started': stamp()}
    if u.scheme == 'https':
        conn = http.client.HTTPSConnection(u.hostname, u.port, timeout=TIMEOUT, context=CTX)
    else:
        conn = http.client.HTTPConnection(u.hostname, u.port, timeout=TIMEOUT)
    try:
        conn.request('GET', (u.path or '/') + ('?' + u.query if u.query else ''),
                     headers={'User-Agent': UA, 'Accept': '*/*', 'Accept-Encoding': 'identity'})
        s = conn.sock
        rec['peer'] = s.getpeername()[0]
        if u.scheme == 'https':
            leaf = s.getpeercert()
            rec['tls'] = {'version': s.version(), 'cipher': s.cipher()[0],
                          'chain_sha256': [sha(c) for c in s.get_verified_chain()],
                          'leaf_subject': dict(x for rdn in leaf['subject'] for x in rdn).get('commonName'),
                          'leaf_issuer': dict(x for rdn in leaf['issuer'] for x in rdn).get('commonName'),
                          'leaf_not_after': leaf['notAfter']}
        r = conn.getresponse()
        body = r.read(MAX_BODY + 1)
        rec.update(status=r.status, headers={k: r.getheader(k) for k in KEEP_HEADERS if r.getheader(k) is not None},
                   truncated=len(body) > MAX_BODY)
        body = body[:MAX_BODY]
        rec.update(bytes=len(body), body_sha256=sha(body), finished=stamp())
        return rec, body
    except (OSError, http.client.HTTPException, ssl.SSLError) as e:
        rec.update(error='%s: %s' % (type(e).__name__, e), finished=stamp())
        return rec, None
    finally:
        conn.close()


class Fetcher:
    """One fetch per URL; bodies kept by SHA-256."""
    def __init__(self):
        self.records, self.bodies = {}, {}

    def __call__(self, url):
        if url not in self.records:
            hops, cur = [], url.split('#')[0]
            for _ in range(MAX_HOPS):
                rec, body = request(cur)
                hops.append(rec)
                loc = rec.get('headers', {}).get('Location')
                if rec.get('status') in (301, 302, 303, 307, 308) and loc:
                    cur = urljoin(cur, loc)
                    continue
                break
            last = hops[-1]
            self.records[url] = {'hops': hops, 'final_url': last['url'], 'status': last.get('status'),
                                 'error': last.get('error'), 'body_sha256': last.get('body_sha256')}
            if body is not None:
                self.bodies[last['body_sha256']] = body
        rec = self.records[url]
        return rec, self.bodies.get(rec['body_sha256'])


def norm(s):
    return re.sub(r'\s+', ' ', html.unescape(html.unescape(s)).translate(QUOTES)).strip()


def json_unescape(t):
    t = re.sub(r'\\u([0-9a-fA-F]{4})', lambda m: chr(int(m.group(1), 16)), t)
    return t.replace('\\"', '"').replace('\\/', '/').replace('\\n', '\n').replace('\\t', '\t')


_variants = {}
PREFERRED = ['pdf-text', 'tags-stripped', 'markdown-stripped', 'json-unescaped', 'text']


def pdf_text(body):
    from pypdf import PdfReader
    return ' '.join(p.extract_text() or '' for p in PdfReader(io.BytesIO(body)).pages)


def variants(body):
    """Normalised texts of one body, by normalisation; a PDF is also read as text. Cached by body hash."""
    h = sha(body)
    if h not in _variants:
        t = body.decode('utf-8', 'replace')
        j = json_unescape(t)
        stripped = re.sub(r'<[^>]+>', ' ', re.sub(r'<(script|style)\b.*?</\1\s*>', ' ', j, flags=re.S | re.I))
        v = {'tags-stripped': norm(stripped), 'markdown-stripped': norm(re.sub(r'\*\*|__|`', '', stripped)),
             'json-unescaped': norm(j), 'text': norm(t)}
        if body.startswith(b'%PDF'):
            try:
                v['pdf-text'] = norm(pdf_text(body))
            except Exception as e:  # recorded with the match, not retried another way
                v['pdf-error'] = '%s: %s' % (type(e).__name__, e)
        _variants[h] = v
    return _variants[h]


def context(text, i, n):
    """About one sentence around text[i:i+n]: out to the nearest sentence end within CONTEXT_CHARS on each side."""
    lo = max(i - CONTEXT_CHARS, 0)
    ends = [m.end() for m in re.finditer(r'[.!?]["\')]? ', text[lo:i])]
    a = lo + ends[-1] if ends else lo
    m = re.search(r'[.!?]["\')]?( |$)', text[i + n:i + n + CONTEXT_CHARS])
    b = i + n + m.end() if m else min(i + n + CONTEXT_CHARS, len(text))
    return ('' if a == 0 or ends else '...') + text[a:b].strip() + ('' if m or b == len(text) else '...')


def search(q, sources):
    """Per source, the normalisations that contain q; context comes from the first, in PREFERRED order."""
    out = []
    for url, endpoint, vs in sources:
        names = [n for n in PREFERRED if n in vs and q in vs[n]]
        if names:
            text = vs[names[0]]
            out.append({'url': url, 'endpoint': endpoint, 'variant': names[0], 'variants': names,
                        'context': context(text, text.find(q), len(q))})
    return out


def find_quote(quote, own, post):
    """Search the note's own sources, then every source of the post; `found_in` says which matched."""
    q = norm(quote)
    where = search(q, own)
    found_in = 'note' if where else None
    if not where:
        where = search(q, [s for s in post if s[1] not in {o[1] for o in own}])
        found_in = 'post' if where else None
    return {'quote': quote, 'found': bool(where), 'found_in': found_in, 'where': where}


def snowflake_time(i):
    ms = (int(i) >> 22) + 1288834974657
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(ms / 1000)) + 'Z'


def alternates(url):
    """Fixed second endpoints, always fetched: X's public syndication JSON for a post, the raw file for a GitHub blob page."""
    m = X_STATUS.match(url)
    if m:
        return [('x-syndication', SYNDICATION % m.group(1))]
    m = GITHUB_BLOB.match(url)
    if m:
        return [('github-raw', 'https://raw.githubusercontent.com/%s/%s/%s/%s' % m.groups())]
    return []


def review_claims(claims, fetch):
    out, own = [], []
    for c in claims:
        urls, sources = [], []
        for url in c['urls']:
            rec, body = fetch(url)
            entry = {'url': url, 'status': rec['status'], 'error': rec['error'], 'final_url': rec['final_url'],
                     'body_sha256': rec['body_sha256']}
            if body is not None:
                sources.append((url, url.split('#')[0], variants(body)))
            for endpoint, alt in alternates(url):
                arec, abody = fetch(alt)
                entry.setdefault('alternates', []).append({'endpoint': endpoint, 'url': alt, 'status': arec['status'],
                                                           'error': arec['error'], 'body_sha256': arec['body_sha256']})
                if abody is not None:
                    sources.append((url, alt, variants(abody)))
            m = X_STATUS.match(url)
            if m:
                entry['post_time_from_id'] = snowflake_time(m.group(1))
            urls.append(entry)
        out.append({'note': c['note'], 'urls': urls})
        own.append(sources)
    post = [s for sources in own for s in sources]
    for c, o, sources in zip(claims, out, own):
        o['quotes'] = [find_quote(q, sources, post) for q in c['quotes']]
    return out


def model_counts(spec, fetch, providers):
    """Models listing at least one endpoint per provider slug, from /api/v1/models and each model's endpoints."""
    rec, body = fetch('https://openrouter.ai/api/v1/models')
    if rec['status'] != 200:
        return {'models_list': {'status': rec['status'], 'error': rec['error']}, 'not_run': 'model list fetch failed'}
    counts, failed = {}, {}
    for m in json.loads(body)['data']:
        erec, ebody = fetch('https://openrouter.ai/api/v1/models/%s/endpoints' % m['id'])
        if erec['status'] != 200:
            failed[m['id']] = erec['status'] if erec['status'] is not None else erec['error']
            continue
        for slug in {e['tag'].split('/')[0] for e in json.loads(ebody)['data']['endpoints']}:
            counts[slug] = counts.get(slug, 0) + 1
    names = {p['slug']: p['name'] for p in providers['data']}
    checks = [dict(c, name=names.get(c['slug']), recomputed=counts.get(c['slug'], 0),
                   match=counts.get(c['slug'], 0) == c['published']) for c in spec['model_counts']]
    return {'models_list': {'status': rec['status'], 'body_sha256': rec['body_sha256'],
                            'models': len(json.loads(body)['data'])},
            'endpoint_fetch_failures': failed, 'models_per_provider': counts,
            'listed_providers_without_models': sorted(set(names) - set(counts)), 'checks': checks}


def tls_date_window(records):
    """Earliest and latest HTTP Date header among responses that arrived over verified TLS."""
    seen = []
    for rec in records.values():
        for h in rec['hops']:
            if 'tls' in h and 'Date' in h.get('headers', {}):
                seen.append((email.utils.parsedate_to_datetime(h['headers']['Date']), urlsplit(h['url']).hostname, h['url']))
    seen.sort()
    pick = lambda x: {'date': x[0].strftime('%Y-%m-%dT%H:%M:%SZ'), 'host': x[1], 'url': x[2]}
    return {'label': 'server time from HTTP Date headers of responses received over TLS verified by the attested code',
            'responses': len(seen), 'hosts': len({x[1] for x in seen}),
            'earliest': pick(seen[0]) if seen else None, 'latest': pick(seen[-1]) if seen else None}


def roughtime_round(servers, label, seed):
    """Query each pinned server; nonce i = sha256(label || seed || reply i-1), so the replies are chained."""
    out, prev = [], b''
    for s in servers:
        key = base64.b64decode(s['public_key'])
        nonce = hashlib.sha256(b'dsmack.sources-reviewer.roughtime/1|' + label + b'|' + seed + prev).digest()
        entry = {'name': s['name'], 'host': s['host'], 'port': s['port'], 'nonce': nonce.hex(),
                 'prev_reply_sha256': sha(prev) if prev else None, 'attempts': []}
        for _ in range(ROUGHTIME_ATTEMPTS):
            try:
                q = roughtime.query(s['host'], s['port'], key, nonce)
            except OSError as e:
                entry['attempts'].append({'guest_time': stamp(), 'error': '%s: %s' % (type(e).__name__, e)})
                continue
            entry['attempts'].append({'guest_time': stamp(), 'address': q['address'], 'rtt_ms': q['rtt_ms']})
            entry.update(request=base64.b64encode(q['request']).decode(), reply=base64.b64encode(q['reply']).decode())
            try:
                entry['verified'] = roughtime.check(q['request'], q['reply'], key, nonce)
                prev = q['reply']
            except (ValueError, KeyError, struct.error) as e:
                entry['verify_error'] = '%s: %s' % (type(e).__name__, e)
            break
        out.append(entry)
    return out


def blob_sha1(b):
    return hashlib.sha1(b'blob %d\0' % len(b) + b).hexdigest()


def run(script, cwd):
    p = subprocess.run([sys.executable, '-I', '-B', script], cwd=cwd, capture_output=True, text=True, timeout=600)
    return {'returncode': p.returncode, 'stdout': p.stdout, 'stderr': p.stderr}


def window(rows, series, a, b):
    return [float(r[series]) for r in rows if a <= r['date'] <= b]


def figure(f, rows, providers, phala):
    k = f['kind']
    if k == 'count':
        return len(providers['data'])
    if k == 'absent':
        return sum(1 for p in providers['data'] for n in f['names'] if n in (p['name'] + ' ' + p['slug']).lower())
    if k in ('phala_post', 'phala_ratio'):
        if k == 'phala_post':
            hit = [p for p in phala if p['posted'] == f['posted']]
            return hit[0][f['field']] if hit else None
        ratios = [p['ratio'] for p in phala if f['from'] <= p['posted'][:10] <= f['to']]
        return {'count': len, 'min': min, 'max': max}[f['stat']](ratios) if ratios else None
    if f['series'] not in rows[0]:
        return None
    v = window(rows, f['series'], f['from'], f['to'])
    if not v:
        return None
    if k == 'share':
        return 100 * sum(v) / sum(window(rows, 'total_all_providers', f['from'], f['to']))
    return (sum(v) / len(v) if k == 'avg' else max(v)) / f['scale']


def parse_phala(stdout):
    out = []
    for line in stdout.splitlines()[1:]:
        p = line.split()
        out.append({'posted': p[0], 'phala_self_B': float(p[1]), 'openrouter_B': float(p[2]), 'ratio': float(p[3])})
    return out


def evaluate(spec, csv_bytes, providers, phala_stdout):
    rows = list(csv.DictReader(io.StringIO(csv_bytes.decode())))
    phala = parse_phala(phala_stdout)
    figs = []
    for f in spec['figures']:
        v = figure(f, rows, providers, phala)
        got = None if v is None else round(v, f['decimals']) if 'decimals' in f else v
        figs.append(dict(f, recomputed=v, recomputed_rounded=got, match=got == f['published']))
    obs = []
    for o in spec['observations']:
        if o['kind'] == 'listed':
            slugs = {p['slug'] for p in providers['data']}
            obs.append(dict(o, value={s: s in slugs for s in o['slugs']}))
        else:
            obs.append(dict(o, value={s: {r['date']: float(r[s]) / o['scale'] for r in rows if o['from'] <= r['date'] <= o['to']}
                                      for s in o['series'] if s in rows[0]}))
    return {'figures': figs, 'observations': obs}


def measure(spec, fetch, work):
    base = 'https://raw.githubusercontent.com/%s/%s/%s/' % (spec['repo'], spec['commit'], spec['dir'])
    pinned, files = {}, {}
    for name, want in spec['blobs'].items():
        rec, body = fetch(base + name)
        got = blob_sha1(body) if body is not None and rec['status'] == 200 else None
        pinned[name] = {'url': base + name, 'status': rec['status'], 'error': rec['error'], 'git_blob_sha1': got,
                        'pinned_git_blob_sha1': want, 'matches_pin': got == want}
        if got == want:
            files[name] = body
    out = {'pinned_files': pinned}
    missing = sorted(set(spec['blobs']) - set(files))
    if missing:
        out['not_run'] = 'pinned files unavailable or not matching the pin: ' + ', '.join(missing)
        return out, None
    for name in ('archive', 'live'):
        d = work / name
        (d / 'raw/providers').mkdir(parents=True)
        for f in ('sum_providers.py', 'compare_phala.py', 'phala_x_posts.tsv'):
            (d / f).write_bytes(files[f])
    with tarfile.open(fileobj=io.BytesIO(files['provider-pages-2026-11-28.tar.gz'])) as t:
        t.extractall(work / 'archive/raw', filter='data')
    arch = {'sum_providers': run('sum_providers.py', work / 'archive')}
    arch_csv = (work / 'archive/daily_by_provider.csv').read_bytes()
    arch['csv_sha256'] = sha(arch_csv)
    arch['csv_equals_published'] = arch_csv == files['daily_by_provider.csv']
    arch['compare_phala'] = run('compare_phala.py', work / 'archive')
    arch.update(evaluate(spec, arch_csv, json.loads(files['providers.json']), arch['compare_phala']['stdout']))
    out['archive'] = arch

    live = {'fetcher': 'review.py replaces fetch_providers.sh (curl): the same URLs, one page file per final HTTP 200'}
    prec, pbody = fetch('https://openrouter.ai/api/v1/providers')
    live['providers_list'] = {'status': prec['status'], 'error': prec['error'], 'body_sha256': prec['body_sha256']}
    if prec['status'] != 200:
        live['not_run'] = 'provider list fetch failed'
        out['live'] = live
        return out, None
    (work / 'live/raw/providers.json').write_bytes(pbody)
    providers = json.loads(pbody)
    pages = {}
    for p in providers['data']:
        rec, body = fetch('https://openrouter.ai/provider/' + p['slug'])
        pages[p['slug']] = {'status': rec['status'], 'error': rec['error'], 'body_sha256': rec['body_sha256']}
        if rec['status'] == 200:
            (work / 'live/raw/providers' / (p['slug'] + '.html')).write_bytes(body)
    live['pages'] = pages
    live['sum_providers'] = run('sum_providers.py', work / 'live')
    live_csv = (work / 'live/daily_by_provider.csv').read_bytes()
    live['csv_sha256'] = sha(live_csv)
    live['compare_phala'] = run('compare_phala.py', work / 'live')
    live.update(evaluate(spec, live_csv, providers, live['compare_phala']['stdout']))
    live['model_counts'] = model_counts(spec, fetch, providers)
    out['live'] = live
    return out, live_csv


def summarize(r):
    f = r['fetches']
    ok = sum(1 for x in f.values() if x['status'] == 200)
    err = sum(1 for x in f.values() if x['error'])
    claim_urls = {u['url'] for c in r['claims'] for u in c['urls']}
    claim_ok = sum(1 for u in claim_urls if f[u]['status'] == 200)
    qs = [q for c in r['claims'] for q in c['quotes']]
    t = r['time']
    w = t['tls_date_headers']
    lines = ['Sources review, %s to %s by the guest clock (set by the host, UTC)' % (r['started'], r['finished']),
             'Server time carried inside verified TLS (HTTP Date headers, %d responses from %d hosts): %s (%s) to %s (%s)' % (
                 w['responses'], w['hosts'], w['earliest']['date'], w['earliest']['host'], w['latest']['date'], w['latest']['host'])
             if w['earliest'] else 'No HTTP Date header arrived over verified TLS']
    for label in ('start', 'end'):
        rt = t['roughtime_' + label]
        good = [x for x in rt if 'verified' in x]
        lines.append('Roughtime at %s: %d of %d pinned servers gave a reply that verifies: %s%s' % (
            label, len(good), len(rt), ', '.join('%s %s (radius %ds)' % (x['name'], x['verified']['midp_utc'], x['verified']['radi'])
                                               for x in good) or 'none',
            ''.join('; %s: %s' % (x['name'], x.get('verify_error') or x['attempts'][-1].get('error')) for x in rt if 'verified' not in x)))
    lines += ['files: ' + ', '.join('%s %s' % (n, h[:16]) for n, h in r['task']['files_sha256'].items()),
             '%d claim URLs: %d returned HTTP 200 (after redirects). %d requests in all: %d HTTP 200, %d other status, %d with no response.' % (
                 len(claim_urls), claim_ok, len(f), ok, len(f) - ok - err, err),
             'Quotes found: %d of %d.' % (sum(q['found'] for q in qs), len(qs)), '']
    for c in r['claims']:
        st = ', '.join('%s %s' % (u['url'], u['status'] if u['status'] is not None else u['error']) +
                       ''.join(' (%s %s)' % (x['endpoint'], x['status'] if x['status'] is not None else x['error'])
                               for x in u.get('alternates', [])) for u in c['urls'])
        qf = ''.join('\n    quote %s: %r' % (('found in %s %s (%s)' % ('this note\'s source' if q['found_in'] == 'note'
                                                                         else 'another note\'s source', q['where'][0]['endpoint'],
                                                                         q['where'][0]['variant']))
                                               if q['found'] else 'NOT FOUND', q['quote']) +
                     ('\n      context: %s' % q['where'][0]['context'] if q['found'] else '') for q in c['quotes'])
        lines.append('note %d: %s%s' % (c['note'], st or 'no URLs', qf))
    m = r['measurements']
    lines.append('')
    for name in ('archive', 'live'):
        if name not in m:
            lines.append('%s: not run (%s)' % (name, m.get('not_run')))
            continue
        x = m[name]
        if 'figures' not in x:
            lines.append('%s: not run (%s)' % (name, x.get('not_run')))
            continue
        hit = sum(g['match'] for g in x['figures'])
        lines.append('%s data: %d of %d published figures recomputed to the same rounded value%s' % (
            name, hit, len(x['figures']),
            '; output CSV byte-identical to the published daily_by_provider.csv' if x.get('csv_equals_published') else ''))
        for g in x['figures']:
            if not g['match']:
                lines.append('  note %d %s %s %s..%s: published %s, recomputed %s (unrounded %s)' % (
                    g['note'], g['kind'], g.get('series', g.get('posted', g.get('stat', ''))), g.get('from', ''), g.get('to', ''),
                    g['published'], g['recomputed_rounded'], g['recomputed'] if g['recomputed'] is None else round(g['recomputed'], 4)))
    mc = m.get('live', {}).get('model_counts')
    if mc and 'checks' in mc:
        lines.append('OpenRouter models API (%d models, %d endpoint lists not fetched): %s' % (
            mc['models_list']['models'], len(mc['endpoint_fetch_failures']),
            ', '.join('note %d %s: %d models (published %d)' % (c['note'], c['name'], c['recomputed'], c['published'])
                      for c in mc['checks'])))
    elif mc:
        lines.append('OpenRouter models API: not run (%s)' % mc['not_run'])
    return '\n'.join(lines) + '\n'


def attest(report_data):
    class Unix(http.client.HTTPConnection):
        def connect(self):
            self.sock = socket.socket(socket.AF_UNIX)
            self.sock.connect('/var/run/dstack.sock')
    conn = Unix('localhost')
    conn.request('POST', '/v1/Attest', json.dumps({'report_data': report_data.hex()}), {'Content-Type': 'application/json'})
    r = conn.getresponse()
    body = json.loads(r.read())
    if r.status != 200:
        raise RuntimeError('Attest: %s' % body)
    return bytes.fromhex(body['attestation'])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--work', type=Path, required=True)
    p.add_argument('--attest', action='store_true')
    a = p.parse_args()
    names = ('claims.json', 'published.json', 'review.py', 'roughtime.py', 'roughtime-servers.json', 'ed25519.py',
             'pypdf-7.1.0-py3-none-any.whl')
    files = {n: (HERE / n).read_bytes() for n in names}
    claims, spec = json.loads(files['claims.json']), json.loads(files['published.json'])
    servers = json.loads(files['roughtime-servers.json'])['servers']
    inputs = hashlib.sha256(b''.join(hashlib.sha256(files[n]).digest() for n in names)).digest()
    blind = os.urandom(32)
    fetch = Fetcher()
    r = {'schema': 'dsmack-sources-review/2', 'started': stamp(),
         'task': {'files_sha256': {n: sha(files[n]) for n in names}, 'inputs_sha256': inputs.hex(),
                  'python': sys.version, 'openssl': ssl.OPENSSL_VERSION,
                  'user_agent': UA, 'max_body_bytes': MAX_BODY, 'timeout_s': TIMEOUT},
         'time': {'guest_clock': 'started and finished are the guest clock, which the host sets',
                  'roughtime_start_seed': 'sha256 over the sha256 digests of roughtime_start_files in that order, then the blind',
                  'roughtime_start_files': list(names), 'roughtime_start_blind': blind.hex(),
                  'roughtime_end_seed': 'sha256 of the canonical report with time.roughtime_end removed'}}
    r['time']['roughtime_start'] = roughtime_round(servers, b'start', inputs + blind)
    r['claims'] = review_claims(claims, fetch)
    r['measurements'], live_csv = measure(spec, fetch, a.work)
    r['fetches'] = fetch.records
    r['time']['tls_date_headers'] = tls_date_window(fetch.records)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w') as t:
        for h in sorted(fetch.bodies):
            info = tarfile.TarInfo(h)
            info.size, info.mode = len(fetch.bodies[h]), 0o644
            t.addfile(info, io.BytesIO(fetch.bodies[h]))
    bodies = gzip.compress(buf.getvalue(), mtime=0)
    (a.out / 'bodies').write_bytes(bodies)
    r['artifacts'] = {'bodies': sha(bodies)}
    if live_csv is not None:
        (a.out / 'live-daily').write_bytes(live_csv)
        r['artifacts']['live-daily'] = sha(live_csv)
    r['finished'] = stamp()
    r['time']['roughtime_end'] = roughtime_round(servers, b'end', hashlib.sha256(canon(r)).digest())
    report = canon(r)
    (a.out / 'report').write_bytes(report)
    summary = summarize(r).encode()
    (a.out / 'summary').write_bytes(summary)
    sys.stdout.write(summary.decode())
    if a.attest:
        (a.out / 'attestation').write_bytes(attest(hashlib.sha256(report).digest() + hashlib.sha256(summary).digest()))


if __name__ == '__main__':
    main()
