#!/usr/bin/env python3
"""Round trip with no real session: log into the fixture in one browser, capture the tab, start a fresh
browser, teleport the tab in with different traits, and check cookies, storage and traits arrived."""
import json, subprocess, time, urllib.request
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
subprocess.run(D + ['down'], check=True, capture_output=True)
