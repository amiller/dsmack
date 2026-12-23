# Test site on http://localhost:8000: /login sets every cookie and storage kind a real login uses; / reports what it sees.
# /fills and /payments show a logged-in account's trades and payments, one row per line.
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
PAGE = b'''<title>fixture</title><pre id=o></pre><script>
const c=Object.fromEntries(document.cookie.split('; ').filter(Boolean).map(s=>s.split('=')));
document.body.insertAdjacentHTML('beforeend','<input id=q style="position:fixed;left:100px;top:300px;width:300px;height:40px">');q.onkeydown=e=>document.title='trusted:'+e.isTrusted;
o.textContent=(c.s2==='lax-session'&&localStorage.token==='ls-tok'&&sessionStorage.tab==='ss-tab'?'logged in as alice':'logged out')
 +'\\nvisible cookies '+document.cookie;</script>'''
LOGIN = b'''<script>localStorage.token='ls-tok';sessionStorage.tab='ss-tab';location='/'</script>'''
TABLES = {'/fills': '''Fills, account DU-4417 (paper)
time symbol side size price
2026-12-17T14:02:11Z ACME BUY 100 41.20
2026-12-17T15:40:03Z GLOBEX SELL 25 310.75
2026-12-18T09:31:55Z INITECH BUY 300 12.04''', '/payments': '''Payments sent by @alice-fixture
date payee amount memo
2026-12-15 @dana $12.00 lunch at the corner place
2026-12-17 @host $40.00 souk-7f3a
2026-12-18 @ravi $7.50 coffee beans'''}
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path in TABLES:
            body = TABLES[self.path] if 's2=lax-session' in self.headers.get('Cookie', '') else 'logged out'
            self.send_response(200); self.send_header('Content-Type', 'text/html'); self.end_headers()
            return self.wfile.write(f'<title>{self.path[1:]}</title><body style="margin:0"><pre style="margin:0">{body}</pre>'.encode())
        self.send_response(200); self.send_header('Content-Type', 'text/html')
        if self.path == '/login':
            for c in ['sid=strict-http; HttpOnly; SameSite=Strict; Path=/', 's2=lax-session; SameSite=Lax; Path=/',
                      'pref=persist; Max-Age=86400; Path=/', 'deep=pathed; Path=/app; Secure']:
                self.send_header('Set-Cookie', c)
        self.end_headers(); self.wfile.write(LOGIN if self.path == '/login' else PAGE)
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', 8000), H).serve_forever()
