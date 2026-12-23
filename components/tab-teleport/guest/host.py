#!/usr/bin/env python3
"""Mac side of the host link, on 127.0.0.1 only: python3 host.py [port]

Clients send the bridge's requests here (GET /health, POST /run, /teleport) plus POST /attest {report_data: 64-byte hex}
and POST /info. The guest reaches this port as 192.168.127.254 through gvproxy, takes requests from /next and answers
on /reply/<id>. Requests with a web Origin are refused, as the bridge does."""
import json, queue, sys, threading, uuid
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

pending, replies = queue.Queue(), {}

class H(BaseHTTPRequestHandler):
    def send(self, code, body=None):
        self.send_response(code); self.send_header('Content-Type', 'application/json'); self.end_headers()
        if body is not None: self.wfile.write(json.dumps(body).encode())
    def relay(self, method, body):
        if self.headers.get('Origin'): return self.send(403, {'ok': False, 'error': 'web origins refused'})
        i, ev = uuid.uuid4().hex, threading.Event(); replies[i] = [ev, None]
        pending.put({'id': i, 'method': method, 'path': self.path, 'body': body})
        if not ev.wait(150): replies.pop(i); return self.send(504, {'ok': False, 'error': 'the guest did not answer in 150s'})
        r = replies.pop(i)[1]; self.send(r['status'], r['body'])
    def do_GET(self):
        if self.path != '/next': return self.relay('GET', None)
        try: self.send(200, pending.get(timeout=25))
        except queue.Empty: self.send(204)
    def do_POST(self):
        if self.headers.get('Content-Type') != 'application/json': return self.send(415, {'ok': False, 'error': 'JSON only'})
        b = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        if not self.path.startswith('/reply/'): return self.relay('POST', b)
        r = replies[self.path[7:]]; r[1] = b; r[0].set(); self.send(200, {})
    def log_message(self, *a): pass

ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1]) if len(sys.argv) > 1 else 18795), H).serve_forever()
