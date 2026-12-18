#!/usr/bin/env python3
"""Drive the guest browser once it dials in: python3 drive.py <out dir> [link url]

Fixture login and probe, an exit-IP check through the browser, a screenshot, and /v1/Attest with a fresh nonce."""
import base64, json, os, sys, time, urllib.request
out, L = sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else 'http://127.0.0.1:18795'

def post(path, body):
    r = urllib.request.Request(L + path, json.dumps(body).encode(), {'Content-Type': 'application/json'})
    d = json.load(urllib.request.urlopen(r, timeout=170))
    if d.get('ok') is False: raise RuntimeError(d['error'])
    return d.get('result', d)

run = lambda op, **a: post('/run', {'op': op, 'args': a})
os.makedirs(out)
for _ in range(120):
    try: run('navigate', url='http://localhost:8000/login'); break
    except Exception as e: print('waiting:', e, flush=True); time.sleep(5)
else: raise TimeoutError('the guest browser did not answer in 10 minutes')
fixture = run('probe')
assert 'logged in as alice' in fixture['text'], fixture['text']
exit_ip = run('navigate', url='https://ipinfo.io/json')['text']
png = run('screenshot')['png']
open(f'{out}/screenshot.png', 'wb').write(base64.b64decode(png.split(',', 1)[1]))
nonce = os.urandom(32).hex()
attest = post('/attest', {'report_data': nonce + '00' * 32})
info = post('/info', {})
r = {'fixture_text': fixture['text'], 'cookies': len(fixture['cookies']), 'traits': fixture['traits'], 'exit_ip': exit_ip,
     'nonce': nonce, 'attest': attest, 'info': info}
json.dump(r, open(f'{out}/drive.json', 'w'), indent=1)
print(json.dumps({k: r[k] for k in ('fixture_text', 'exit_ip')}, indent=1), '\nattest keys:', sorted(attest), '\ninfo keys:', sorted(info))
