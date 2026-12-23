# Loopback bridge between a client (sender, agent, tests) and the receiver extension in this container's browser.
import base64, hashlib, io, json, os, subprocess, tarfile, threading, time, uuid
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path

cmds, waiting, cv = [], {}, threading.Condition()
gen = 0  # browser generation; a poll begun before a trait restart belongs to the old browser and gets nothing

def run(op, args, timeout=90):
    cid = uuid.uuid4().hex; ev = threading.Event(); waiting[cid] = [ev, None]
    with cv: cmds.append({'id': cid, 'op': op, 'args': args}); cv.notify_all()
    if not ev.wait(timeout): raise TimeoutError(f'{op}: no answer from the extension in {timeout}s')
    return waiting.pop(cid)[1]

def set_traits(t):
    if t == json.load(open('/tmp/traits.json')): return False
    global gen
    # Stop first: if no chromium has started yet this fails before the new traits are written, and the caller retries.
    subprocess.run(['pkill', '-INT', '-x', 'chromium'], check=True)
    json.dump(t, open('/tmp/traits.json', 'w'))
    while subprocess.run(['pgrep', '-x', 'chromium'], capture_output=True).returncode == 0: time.sleep(0.2)
    with cv: gen += 1; cv.notify_all()
    return True

def next_cmd():
    with cv:
        g = gen
        cv.wait_for(lambda: cmds or gen != g, timeout=20)
        return cmds.pop(0) if cmds and gen == g else None

def xdo(*a): subprocess.run(['xdotool', *map(str, a)], check=True, env={'DISPLAY': ':1'})

def x_input(op, a):
    # Real X input (trusted events, no CDP). click/move take page coordinates, as in a screenshot.
    if op in ('click', 'move'):
        v = run('viewport', {})['result']
        xdo('mousemove', round(v['x'] + a['x']), round(v['y'] + a['y']))
        if op == 'click': xdo('click', 1)
    elif op == 'type': xdo('type', '--delay', 40, a['text'])
    elif op == 'key': xdo('key', a['keys'])
    elif op == 'scroll': xdo('click', '--repeat', abs(a['dy']), 5 if a['dy'] > 0 else 4)
    return {'id': None, 'ok': True, 'result': {}}

# A record turn's pages, in /tmp, which is the browser service's private /run/dsmack in a guest.
REC = Path('/tmp/recording')
snaps = []

def snap():
    p = run('snap', {})['result']
    d = REC/f'{len(snaps) + 1:03d}'
    d.mkdir(parents=True)
    t = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    (d/'page.json').write_text(json.dumps({'url': p['url'], 'title': p['title'], 'time': t}))
    (d/'text.txt').write_bytes(p['text'].encode())
    (d/'screen.jpg').write_bytes(base64.b64decode(p['jpeg'].split(',', 1)[1]))
    snaps.append({'time': t, 'url': p['url']})
    return {'id': None, 'ok': True, 'result': {'n': len(snaps), 'url': p['url']}}

def seal(b):
    """Add the record turn's transcript, then return C (find.py tree_digest of the recording: sha256 of the canonical
    [[path, sha256], ...]), the recording as a deterministic tar encrypted with age to the request's recipient, and the
    snapshots' times and URLs."""
    REC.mkdir(exist_ok=True)
    (REC/'transcript.jsonl').write_bytes(base64.b64decode(b['transcript']))
    # Beside each page's text, sha256(salt || line) of each line split on \n, and the 16-byte salts: a view stages
    # some lines with their salts, and find.py checks them against lines.json, a file of the recording.
    for t in REC.glob('*/text.txt'):
        lines = t.read_bytes().split(b'\n')
        salts = [os.urandom(16) for _ in lines]
        (t.parent/'lines.json').write_text(json.dumps([hashlib.sha256(s + l).hexdigest() for s, l in zip(salts, lines)]))
        (t.parent/'salts.json').write_text(json.dumps([s.hex() for s in salts]))
    files = sorted(p for p in REC.rglob('*') if not p.is_dir())
    rows = [[str(p.relative_to(REC)), hashlib.sha256(p.read_bytes()).hexdigest()] for p in files]
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w', format=tarfile.USTAR_FORMAT) as tar:
        for (name, _), p in zip(rows, files):
            info = tarfile.TarInfo(name)
            info.size, info.mode = p.stat().st_size, 0o600
            tar.addfile(info, io.BytesIO(p.read_bytes()))
    enc = subprocess.run(['age', '-r', b['recipient']], input=raw.getvalue(), capture_output=True, check=True).stdout
    c = hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()
    return {'C': c, 'enc': base64.b64encode(enc).decode(), 'snapshots': snaps}

class H(BaseHTTPRequestHandler):
    def send(self, code, body=None):
        self.send_response(code); self.send_header('Content-Type', 'application/json'); self.end_headers()
        if body is not None: self.wfile.write(json.dumps(body).encode())
    def body(self):
        o = self.headers.get('Origin')
        if o and not o.startswith('chrome-extension://'): raise PermissionError(f'origin {o} refused')
        if self.headers.get('Content-Type') != 'application/json': raise PermissionError('JSON only')
        return json.loads(self.rfile.read(int(self.headers['Content-Length'])))
    def do_GET(self):
        if self.path == '/health': return self.send(200, {'ok': True})
        if self.path == '/cmd':
            c = next_cmd()
            return self.send(200, c) if c else self.send(204)
        self.send(404)
    def do_POST(self):
        try:
            b = self.body()
            if self.path == '/result':
                w = waiting[b['id']]; w[1] = b; w[0].set(); return self.send(200, {})
            if self.path == '/teleport':
                if b == {}: b = json.load(open('/tmp/tab.json'))  # an agent turn's tab, which guest.sh stored
                restarted = set_traits(b['traits'])
                return self.send(200, {'restarted': restarted, **run('apply', b)})
            if self.path == '/seal': return self.send(200, seal(b))
            if self.path == '/run':
                op, args = b['op'], b.get('args', {})
                if op == 'snap': return self.send(200, snap())
                return self.send(200, x_input(op, args) if op in ('click', 'move', 'type', 'key', 'scroll') else run(op, args))
            self.send(404)
        except Exception as e: self.send(400, {'ok': False, 'error': f'{type(e).__name__}: {e}'})
    def log_message(self, *a): pass

ThreadingHTTPServer(('0.0.0.0', 7900), H).serve_forever()
