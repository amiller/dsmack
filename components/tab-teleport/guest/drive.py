#!/usr/bin/env python3
"""Drive the guest once it dials in: python3 drive.py <out dir> [link url]

/v1/Attest with a fresh nonce (decoded with dstack-compat/guest_attest.py) and /v1/Info first, since they need no browser;
then fixture login and probe, a screenshot, real X input (click and type) on the fixture, the exit IP as the browser sees it and a YouTube screenshot (both need the WireGuard profile)."""
import base64, hashlib, json, os, sys, time, urllib.request
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[3]/'dstack-compat'))
import guest_attest
out, L = Path(sys.argv[1]), sys.argv[2] if len(sys.argv) > 2 else 'http://127.0.0.1:18795'

def post(path, body):
    r = urllib.request.Request(L + path, json.dumps(body).encode(), {'Content-Type': 'application/json'})
    d = json.load(urllib.request.urlopen(r, timeout=170))
    if d.get('ok') is False: raise RuntimeError(d['error'])
    return d.get('result', d)

def save(name, v): (out/name).write_text(json.dumps(v, indent=1)); print(name, json.dumps(v)[:600], flush=True)
run = lambda op, **a: post('/run', {'op': op, 'args': a})
out.mkdir()
for _ in range(120):
    try: info = post('/info', {}); break
    except Exception as e: print('waiting:', e, flush=True); time.sleep(5)
else: raise TimeoutError('the guest did not dial in within 10 minutes')
save('info.json', info)
nonce = os.urandom(32).hex()
attest = post('/attest', {'report_data': nonce + '00' * 32})
(out/'attest.json').write_text(json.dumps(attest))
a = guest_attest.verify(bytes.fromhex(attest['attestation']))
save('attest-decoded.json', {'response_keys': sorted(attest), 'nonce': nonce, 'report_data_matches': a['report_data'].hex() == nonce + '00' * 32,
     'caller_is_browser': a['caller'] == hashlib.sha256(b'browser').digest(),
     **{k: a[k].hex() for k in ('os_image_hash', 'manifest_sha256', 'run', 'caller', 'head', 'key_id', 'client_data_hash')},
     'assertion_bytes': len(a['assertion']), 'system_events': [n for n, _ in a['system_events']]})
for _ in range(60):
    try: run('navigate', url='http://localhost:8000/login'); break
    except Exception as e: print('waiting for the browser:', e, flush=True); time.sleep(5)
else: raise TimeoutError('the guest browser did not answer within 5 minutes')
fixture = run('probe')
save('fixture.json', {k: fixture[k] for k in ('text', 'traits')} | {'cookies': len(fixture['cookies'])})
(out/'fixture.png').write_bytes(base64.b64decode(run('screenshot')['png'].split(',', 1)[1]))
run('click', x=250, y=320); run('type', text='hello')
typed = run('probe')
save('input.json', {'focused': typed['focused'], 'title': typed['title']})
assert typed['focused'] == 'hello' and typed['title'] == 'trusted:true', (typed['focused'], typed['title'])
exit_ip = run('navigate', url='https://ipinfo.io/json')
save('exit-ip.json', exit_ip['text'])
(out/'exit-ip.png').write_bytes(base64.b64decode(run('screenshot')['png'].split(',', 1)[1]))
run('navigate', url='https://www.youtube.com/')
(out/'youtube.png').write_bytes(base64.b64decode(run('screenshot')['png'].split(',', 1)[1]))
