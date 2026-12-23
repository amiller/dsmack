"""dsmack-agent studio DIR: a page on 127.0.0.1 for making views of the recordings of the record turns under DIR.

Recordings are decrypted in this process with RECORDING_KEY on request; their text goes only to the page, whose URL
carries a random token, and is never written to disk. Run calls `dsmack-agent run --view`, and the view's proof is
rendered by the proof verifier's own site (components/dsmack-verify), served here.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import threading
from urllib.parse import unquote

SKILL = Path(__file__).resolve().parent
VERIFIER = SKILL.parents[2]/'components/dsmack-verify'
TYPES = {'.html': 'text/html', '.mjs': 'text/javascript', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json',
         '.jpg': 'image/jpeg', '.tar': 'application/x-tar'}


def serve(root, port, recording, view_tree, leak_hits, staged_lines):
    token, jobs = secrets.token_urlsafe(24), {}

    def sub(*names):
        for n in names:
            assert re.fullmatch(r'[\w.:-]+', n) and n not in ('.', '..'), f'bad name {n!r}'
        return root.joinpath(*names)

    def pages(name):
        c, files = recording(sub(name))
        return c, files, sorted({n.split('/')[0] for n in files if n.endswith('/text.txt')})

    def listing():
        dirs = sorted(p for p in root.iterdir() if p.is_dir())
        views = [p for p in dirs if (p/'record').is_symlink()]
        def view(p):
            req, verdict = json.loads((p/'request.json').read_bytes()), p/'artifacts/verdict'
            v = json.loads(verdict.read_bytes()) if verdict.exists() else {}
            return {'name': p.name, 'prompt': req['prompt'], 'answer': v.get('answer'), 'staged': v.get('staged'),
                    'proof': (p/'card/card.json').exists(), 'tar': (p/'card.tar').exists()}
        return {'records': [{'name': p.name, **json.loads((p/'artifacts/verdict').read_bytes())['recording'],
                             'proof': (p/'card/card.json').exists(), 'views': [view(v) for v in views if (v/'record').resolve() == p]}
                            for p in dirs if (p/'artifacts/recording-enc').exists()], 'jobs': list(jobs)}

    def record(name):
        c, files, ps = pages(name)
        return {'name': name, 'C': c, 'pages': [{'page': n, **json.loads(files[f'{n}/page.json']),
                                                 'lines': files[f'{n}/text.txt'].decode().split('\n')} for n in ps]}

    def preview(q):
        """What a view staging q['stage'] would carry from the recording, and the recording's other lines and URLs found
        in it, in the question or in the record proof the view proof holds."""
        tree, _, _ = view_tree(sub(q['record']), q['stage'])
        staged = {n: b for n, b in tree.items() if n != 'index'}
        question = {'question': '\n'.join([q['prompt'], *q['answers']]).encode()}
        rcard = sub(q['record'], 'card')
        held = {'record/' + str(p.relative_to(rcard)): p.read_bytes() for p in sorted(rcard.rglob('*')) if p.is_file()}
        _, files = recording(sub(q['record']))
        hits, needles, _ = leak_hits(staged | question | held, files, staged_lines(q['stage'], files))
        return {'disclose': [{'name': n, 'bytes': len(b), 'text': None if n.endswith('.jpg') else b.decode()} for n, b in staged.items()],
                'hits': [{'file': f, 'offset': o, 'times': t, 'label': l} for f, o, t, l in hits], 'needles': needles}

    def start(q):
        out = sub(q['out'])
        cmd = [sys.executable, str(SKILL/'dsmack-agent'), 'run', '--view', str(sub(q['record'])), '--stage', ','.join(q['stage']),
               '--prompt', q['prompt'], '--answers', ','.join(q['answers']), '--runs', '3', '--tools', 'Read,Grep,Glob', '--out', str(out)]
        job = jobs[out.name] = {'log': '', 'code': None}
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        def pump():
            for line in p.stdout:
                job['log'] += line
            job['code'] = p.wait()
        threading.Thread(target=pump, daemon=True).start()
        return {'out': out.name}

    def bundle(q):
        args = [x for k in ('made_by', 'note') if q.get(k) for x in ('--' + k.replace('_', '-'), q[k])]
        p = subprocess.run([sys.executable, str(SKILL/'dsmack-agent'), 'proof', str(sub(q['out'])), '--tar', *args], capture_output=True, text=True)
        return {'code': p.returncode, 'log': p.stderr, 'tar': str(sub(q['out'], 'card.tar'))}

    def static(rest):
        """dsmack-verify files (site/, the .mjs modules) at verifier/…, and a turn's card/ and card.tar at out/NAME/…"""
        if rest[0] == 'verifier':
            assert rest[1:2] == ['site'] or len(rest) == 2 and rest[1].endswith('.mjs'), 'not a verifier file'
            sub(*rest[1:])
            return (VERIFIER.joinpath(*rest[1:]) / ('index.html' if rest[-1] == 'site' else '')).read_bytes()
        assert rest[2:3] == ['card'] or rest[2:] == ['card.tar'], 'not a proof file'
        return sub(*rest[1:]).read_bytes()

    GET = {'list': lambda r: listing(), 'record': lambda r: record(r[0]), 'run': lambda r: jobs[r[0]]}
    POST = {'preview': preview, 'run': start, 'bundle': bundle}

    class Handler(BaseHTTPRequestHandler):
        def send(self, code, body, kind):
            self.send_response(code)
            for k, v in (('content-type', kind), ('cache-control', 'no-store'), ('referrer-policy', 'no-referrer'),
                         ('x-content-type-options', 'nosniff'), ('content-length', str(len(body)))):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def route(self, table):
            parts = [unquote(p) for p in self.path.split('?')[0].split('/')[1:]]
            if parts[0] != token:
                return self.send(403, b'forbidden\n', 'text/plain')
            rest = [p for p in parts[1:] if p] or ['studio.html']
            try:
                if rest[0] == 'api':
                    if table is POST:
                        q = json.loads(self.rfile.read(int(self.headers['content-length'])))
                        return self.send(200, json.dumps(POST[rest[1]](q)).encode(), 'application/json')
                    if rest[1] == 'screen':
                        return self.send(200, recording(sub(rest[2]))[1][f'{sub(rest[3]).name}/screen.jpg'], 'image/jpeg')
                    return self.send(200, json.dumps(GET[rest[1]](rest[2:])).encode(), 'application/json')
                assert table is GET, 'not found'
                body = (SKILL/'studio.html').read_bytes() if rest == ['studio.html'] else static(rest)
                return self.send(200, body, TYPES.get(Path(rest[-1]).suffix, 'text/html' if rest[-1] == 'site' else 'application/octet-stream'))
            except Exception as e:
                return self.send(400, f'{type(e).__name__}: {e}\n'.encode(), 'text/plain')

        def do_GET(self):
            self.route(GET)

        def do_POST(self):
            self.route(POST)

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(('127.0.0.1', port), Handler)
    print(f'http://127.0.0.1:{server.server_port}/{token}/', file=sys.stderr, flush=True)
    server.serve_forever()
