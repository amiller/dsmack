#!/usr/bin/env python3
"""Round trip with no real session: log into the fixture in one browser, capture the tab, start a fresh
browser, teleport the tab in with different traits, and check cookies, storage and traits arrived."""
import base64, hashlib, io, json, subprocess, tarfile, time, urllib.request
B, D = 'http://127.0.0.1:7901', ['docker', 'compose', '-p', 'tt-test', '-f', 'compose.yml']

def post(path, body):
    r = urllib.request.Request(B + path, json.dumps(body).encode(), {'Content-Type': 'application/json'})
    d = json.load(urllib.request.urlopen(r, timeout=120))
    if d.get('ok') is False: raise RuntimeError(d['error'])
    return d.get('result', d)

def fresh():
    subprocess.run(D + ['down'], check=True, capture_output=True)
    subprocess.run(D + ['up', '-d', '--build'], check=True, capture_output=True)
    for _ in range(30):
        try: return post('/run', {'op': 'navigate', 'args': {'url': 'http://localhost:8000/'}})
        except Exception: time.sleep(1)
    raise TimeoutError('browser did not come up')

key = lambda c: (c['domain'], c['path'], c['name'])
attrs = lambda cs: sorted((key(c), c['value'], c['httpOnly'], c['secure'], c['sameSite'], c['session'], c['hostOnly']) for c in cs)

fresh(); post('/run', {'op': 'navigate', 'args': {'url': 'http://localhost:8000/login'}})
a = post('/run', {'op': 'capture'})
assert 'logged in as alice' in post('/run', {'op': 'probe'})['text']
a['traits'] = {'userAgent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
               'languages': ['de-DE', 'de'], 'timeZone': 'Europe/Berlin', 'screen': [1280, 800]}
assert 'logged out' in fresh()['text']
print('teleport:', post('/teleport', a))
b = post('/run', {'op': 'probe'})
assert 'logged in as alice' in b['text'], b['text']
assert attrs(a['cookies']) == attrs(b['cookies']), (attrs(a['cookies']), attrs(b['cookies']))
for k, v in a['traits'].items(): assert b['traits'][k] == v, (k, v, b['traits'][k])
post('/run', {'op': 'click', 'args': {'x': 250, 'y': 320}}); post('/run', {'op': 'type', 'args': {'text': 'hello'}})
p = post('/run', {'op': 'probe'})
assert p['focused'] == 'hello' and p['title'] == 'trusted:true', (p['focused'], p['title'])
print('ok: cookies', len(b['cookies']), 'traits', b['traits'])

for path, row in (('/fills', '2026-12-17T14:02:11Z ACME BUY 100 41.20'), ('/payments', '2026-12-17 @host $40.00 souk-7f3a')):
    t = post('/run', {'op': 'navigate', 'args': {'url': 'http://localhost:8000' + path}})['text'].split('\n')
    assert len(t) == 5 and t[2 if path == '/fills' else 3] == row, t
post('/run', {'op': 'navigate', 'args': {'url': 'http://localhost:8000/'}})

# A record turn's snap and seal: decrypt with a fresh age key and check C is the recording's tree_digest (find.py).
assert post('/run', {'op': 'snap'})['n'] == 1
age = lambda *a, **kw: subprocess.run(D + ['exec', '-T', 'browser', *a], capture_output=True, check=True, **kw).stdout
recipient = age('sh', '-c', 'age-keygen -o /tmp/k 2>/dev/null && age-keygen -y /tmp/k', text=True).strip()
s = post('/seal', {'recipient': recipient, 'transcript': base64.b64encode(b'{"type":"result"}\n').decode()})
raw = age('age', '-d', '-i', '/tmp/k', input=base64.b64decode(s['enc']))
with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
    files = {m.name: tar.extractfile(m).read() for m in tar.getmembers()}
rows = [[n, hashlib.sha256(v).hexdigest()] for n, v in files.items()]
assert b'logged in as alice' in files['001/text.txt'] and set(json.loads(files['001/page.json'])) == {'url', 'title', 'time'}
assert [r[0] for r in rows] == ['001/lines.json', '001/page.json', '001/salts.json', '001/screen.jpg', '001/text.txt', 'transcript.jsonl'], rows
lines, salts = files['001/text.txt'].split(b'\n'), json.loads(files['001/salts.json'])
assert json.loads(files['001/lines.json']) == [hashlib.sha256(bytes.fromhex(s) + l).hexdigest() for s, l in zip(salts, lines)]
assert s['C'] == hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
print('ok: recording', s['C'], s['snapshots'])
subprocess.run(D + ['down'], check=True, capture_output=True)
