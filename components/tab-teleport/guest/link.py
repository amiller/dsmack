# Guest side of the host link. Nothing reaches the guest inbound, so this long-polls the Mac's loopback link (host.py)
# for requests, answers them from the bridge, and posts the answers back. /attest and /info go to the dstack socket.
import http.client, json, socket, sys, time, urllib.request
HOST = sys.argv[1]

class Dstack(http.client.HTTPConnection):
    def connect(self): self.sock = socket.socket(socket.AF_UNIX); self.sock.connect('/var/run/dstack.sock')

def call(conn, method, path, body):
    conn.request(method, path, None if body is None else json.dumps(body), {'Content-Type': 'application/json'})
    r = conn.getresponse(); return r.status, json.loads(r.read() or 'null')

def answer(m):
    if m['path'] == '/attest': return call(Dstack('localhost'), 'POST', '/v1/Attest', {'report_data': m['body']['report_data']})
    if m['path'] == '/info': return call(Dstack('localhost'), 'POST', '/v1/Info', {})
    return call(http.client.HTTPConnection('127.0.0.1', 7900, timeout=120), m['method'], m['path'], m['body'])

while True:
    try: r = urllib.request.urlopen(HOST + '/next', timeout=40)
    except OSError as e: print('link:', e, flush=True); time.sleep(1); continue
    if r.status == 204: continue
    m = json.load(r)
    try: status, body = answer(m)
    except Exception as e: status, body = 502, {'ok': False, 'error': f'{type(e).__name__}: {e}'}
    urllib.request.urlopen(urllib.request.Request(HOST + '/reply/' + m['id'], json.dumps({'status': status, 'body': body}).encode(),
                                                  {'Content-Type': 'application/json'}), timeout=30)
