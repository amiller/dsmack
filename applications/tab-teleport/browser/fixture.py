# Test site on http://localhost:8000: /login sets every cookie and storage kind a real login uses; / reports what it sees.
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
PAGE = b'''<title>fixture</title><pre id=o></pre><script>
const c=Object.fromEntries(document.cookie.split('; ').filter(Boolean).map(s=>s.split('=')));
document.body.insertAdjacentHTML('beforeend','<input id=q style="position:fixed;left:100px;top:300px;width:300px;height:40px">');q.onkeydown=e=>document.title='trusted:'+e.isTrusted;
o.textContent=(c.s2==='lax-session'&&localStorage.token==='ls-tok'&&sessionStorage.tab==='ss-tab'?'logged in as alice':'logged out')
 +'\\nvisible cookies '+document.cookie;</script>'''
LOGIN = b'''<script>localStorage.token='ls-tok';sessionStorage.tab='ss-tab';location='/'</script>'''
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header('Content-Type', 'text/html')
        if self.path == '/login':
            for c in ['sid=strict-http; HttpOnly; SameSite=Strict; Path=/', 's2=lax-session; SameSite=Lax; Path=/',
                      'pref=persist; Max-Age=86400; Path=/', 'deep=pathed; Path=/app; Secure']:
                self.send_header('Set-Cookie', c)
        self.end_headers(); self.wfile.write(LOGIN if self.path == '/login' else PAGE)
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', 8000), H).serve_forever()
