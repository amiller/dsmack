"""Codex through the chatgpt-subscription sentinel, against a local TLS mock of chatgpt.com and auth.openai.com.

testdata/codex/*.jsonl are `codex exec --json` output of codex-cli 0.177.4 against a local mock, the second with
an `OpenAI-Model` response header naming another model.
"""
import base64
import http.server
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.request

import pytest

TURNS = Path(__file__).resolve().parent
SENTINEL_SOURCE = TURNS.parents[1]/'base-vm/browser-sandbox-v1/source/guest/sentinel'
sys.path.insert(0, str(SENTINEL_SOURCE))
sys.path.insert(0, str(TURNS))
from harness.sentinel.sentinel_chatgpt import ChatgptSentinel  # noqa: E402
import find  # noqa: E402  (puts dashcam/ on sys.path)
import dashcam  # noqa: E402

MODEL = 'gpt-6.2-sol'


def jwt(exp):
    part = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip('=')
    return part({'alg': 'none'}) + '.' + part({'exp': exp}) + '.sig'


# Account headers as chatgpt.com sends them with each Responses call; none may reach the dashcam chain.
ACCOUNT_HEADERS = {'x-codex-plan-type': 'plus', 'x-codex-primary-used-percent': '12', 'x-codex-primary-window-minutes': '300',
                   'x-codex-credits-balance': '5', 'x-codex-credits-has-credits': 'true'}


def sse(model, served):
    usage = {'input_tokens': 10, 'output_tokens': 1, 'total_tokens': 11}
    events = [{'type': 'response.created', 'response': {'id': 'resp_1', 'model': served, 'status': 'in_progress'}},
              {'type': 'response.output_text.delta', 'delta': 'secret output'},
              {'type': 'response.completed', 'response': {'id': 'resp_1', 'model': served, 'status': 'completed', 'usage': usage}}]
    return ''.join('event: %s\ndata: %s\n\n' % (e['type'], json.dumps(e)) for e in events).encode()


class Upstream(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_POST(self):
        body = self.rfile.read(int(self.headers['Content-Length']))
        mock = self.server.mock
        mock['seen'].append({'path': self.path, 'headers': {k.lower(): v for k, v in self.headers.items()}, 'body': body})
        if self.path == '/oauth/token':
            mock['valid'] = jwt(int(time.time()) + 3600)
            status, out = 200, json.dumps({'access_token': mock['valid'], 'refresh_token': 'refresh-2'}).encode()
        elif self.headers['Authorization'] != 'Bearer ' + mock['valid']:
            status, out = 401, b'{"error":"token_expired"}'
        else:
            status, out = 200, sse(MODEL, json.loads(body)['model'])
        self.send_response(status)
        self.send_header('Content-Type', 'text/event-stream')
        for k, v in ACCOUNT_HEADERS.items():
            self.send_header(k, v)
        self.send_header('Content-Length', str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass


@pytest.fixture
def upstream(tmp_path):
    cert, key = tmp_path/'cert.pem', tmp_path/'key.pem'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert, '-days', '1',
                    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost'], check=True, capture_output=True)
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Upstream)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    origin = 'https://localhost:%d' % server.server_address[1]
    server.mock = {'seen': [], 'valid': jwt(int(time.time()) + 3600), 'origin': origin, 'ca': str(cert)}
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.mock
    server.shutdown()


def auth_json(mock, access):
    return json.dumps({'auth_mode': 'chatgpt', 'tokens': {
        'id_token': jwt(0), 'access_token': access, 'refresh_token': 'refresh-1', 'account_id': 'account-1',
        'oauth_provenance': {'issuer': mock['origin'], 'client_id': 'client-1'}}})


def sentinel(mock, access):
    return ChatgptSentinel('t', 'tok', mock['origin'], mock['ca'], auth_json(mock, access))


def responses(s, path='/tok/backend-api/codex/responses'):
    headers = {'Authorization': 'Bearer sentinel', 'chatgpt-account-id': 'other', 'Accept-Encoding': 'gzip',
               'Content-Type': 'application/json'}
    return s.handle('POST', path, headers, json.dumps({'model': MODEL, 'stream': True}).encode())


def test_swaps_credential_and_forwards_path_verbatim(upstream):
    status, _, body = responses(sentinel(upstream, upstream['valid']), '/tok/backend-api/codex/responses?x=1')
    assert status == 200 and b'"model": "gpt-6.2-sol"' in body
    seen, = upstream['seen']
    assert seen['path'] == '/backend-api/codex/responses?x=1'
    assert seen['headers']['authorization'] == 'Bearer ' + upstream['valid']
    assert seen['headers']['chatgpt-account-id'] == 'account-1'
    assert seen['headers']['accept-encoding'] == 'identity'


def test_refuses_other_paths_and_tokens(upstream):
    s = sentinel(upstream, upstream['valid'])
    assert responses(s, '/tok/v1/messages')[0] == 404
    assert responses(s, '/other/backend-api/codex/responses')[0] == 404
    assert upstream['seen'] == []


def test_refreshes_an_expiring_token_first(upstream):
    s = sentinel(upstream, jwt(int(time.time()) + 60))
    assert responses(s)[0] == 200
    refresh, call = upstream['seen']
    assert refresh['path'] == '/oauth/token' and json.loads(refresh['body']) == {
        'client_id': 'client-1', 'grant_type': 'refresh_token', 'refresh_token': 'refresh-1', 'refresh_reason': 'proactive_expiry'}
    assert call['headers']['authorization'] == 'Bearer ' + upstream['valid']


def test_refreshes_once_on_401_and_keeps_the_rotated_refresh_token(upstream):
    s = sentinel(upstream, jwt(int(time.time()) + 3000))
    assert responses(s)[0] == 200
    assert [x['path'] for x in upstream['seen']] == ['/backend-api/codex/responses', '/oauth/token', '/backend-api/codex/responses']
    assert json.loads(upstream['seen'][1]['body'])['refresh_reason'] == 'unauthorized_recovery'
    assert s.refresh_token == 'refresh-2'


def test_dashcam_records_requested_and_served_model_without_tokens(upstream, tmp_path):
    (tmp_path/'chain').mkdir()
    (tmp_path/'auth.json').write_text(auth_json(upstream, upstream['valid']))
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
    proc = subprocess.Popen([sys.executable, '-B', str(TURNS/'dashcam/sentinel_rec.py'), '--dashcam', str(tmp_path/'chain'),
                             '--sentinel-source', str(SENTINEL_SOURCE), '--run-id', 't', '--token', 'tok',
                             '--listen-host', '127.0.0.1', '--listen-port', str(port), '--provider-route', upstream['origin'],
                             '--ca-bundle', upstream['ca'], '--auth-mode', 'chatgpt-subscription',
                             '--credential-file', str(tmp_path/'auth.json'), '--allow-group-readable-credential-file',
                             '--ready-file', str(tmp_path/'ready'), '--models-only'])
    try:
        while not (tmp_path/'ready').exists():
            assert proc.poll() is None
            time.sleep(0.05)
        request = urllib.request.Request('http://127.0.0.1:%d/tok/backend-api/codex/responses' % port,
                                         json.dumps({'model': MODEL, 'input': 'secret prompt'}).encode(),
                                         {'Authorization': 'Bearer sentinel', 'chatgpt-account-id': 'other'})
        assert urllib.request.urlopen(request).status == 200
        recording = find.fetch_dashcam('http://127.0.0.1:%d/tok' % port)
    finally:
        proc.terminate()
        proc.wait()
    find.close_dashcam(recording, tmp_path)
    log = dashcam.verify(tmp_path/'dashcam-chain', (tmp_path/'dashcam-head').read_text().strip())
    assert list(dashcam.model_calls(log)) == [{'requested_model': MODEL, 'response_model': MODEL, 'status': 200,
                                               'openai_model': None, 'event_openai_model': []}]
    raw = (tmp_path/'dashcam-chain').read_text() + (tmp_path/'dashcam-head').read_text()
    assert 'refresh-1' not in raw and upstream['valid'].split('.')[1] not in raw
    decoded = raw + ''.join(base64.b64decode(e['data']).decode() for e in log)
    for word in ['plan-type', 'plus', 'credit', 'usage', 'used-percent', 'window', 'account', 'secret', 'tokens']:
        assert word not in decoded.lower(), word


FAKE_CODEX = '''#!/usr/bin/env python3
import json, sys
sys.path.insert(0, DASHCAM_SOURCE)
from dashcam import Chain
if sys.argv[1] == '--version':
    print('codex-cli 0.177.4'); sys.exit()
model = sys.argv[sys.argv.index('-m') + 1]
served, header = SERVED, HEADER
path = '/<token>/backend-api/codex/responses'
chain = Chain(CHAIN)
chain.append('sentinel', 'request', json.dumps({'model': model}).encode(), {'method': 'POST', 'path': path})
events = [{'type': 'response.completed', 'response': {'model': served}}]
chain.append('sentinel', 'response', ''.join('data: %s\\n\\n' % json.dumps(e) for e in events).encode(),
             {'path': path, 'status': 200, 'headers': {'OpenAI-Model': header} if header else {}})
sys.stdout.write(open(FIXTURE).read())
'''


class TestCodexTurn:
    @pytest.fixture(autouse=True)
    def setup(self, tmp_path, monkeypatch):
        self.tmp = tmp_path
        self.inputs = tmp_path/'inputs'
        (self.inputs/'src').mkdir(parents=True)
        (self.inputs/'src/a.py').write_text('def f():\n    return 1\n')
        (tmp_path/'chain').mkdir()
        monkeypatch.setenv('SENTINEL_ENDPOINT', 'http://sentinel:8100/tok')
        chain = dashcam.Chain(tmp_path/'chain')
        monkeypatch.setattr(find, 'fetch_dashcam', lambda endpoint: {
            'chain': chain.path.read_text() if chain.path.exists() else '', 'head': chain.state.read_text() if chain.state.exists() else ''})
        self.spec = {'schema': 'dsmack-agent-turn/1', 'prompt': 'Does f return 1?', 'state_in': None,
                     'answers': ['yes', 'no', 'unclear'], 'runs': 3, 'aggregate': 'unanimous',
                     'agent': {'cli': 'codex', 'cli_version': '0.177.4', 'cli_sha256': None, 'model': MODEL,
                               'sandbox': 'danger-full-access', 'wall_seconds': 30, 'settings': {'web_search': 'disabled'}},
                     'inputs_sha256': find.tree_digest(self.inputs)}

    def run(self, served=MODEL, header=None, fixture='codex-exec.jsonl'):
        cli = self.tmp/'codex'
        cli.write_text(FAKE_CODEX.replace('DASHCAM_SOURCE', repr(str(TURNS/'dashcam'))).replace('CHAIN', repr(str(self.tmp/'chain')))
                       .replace('SERVED', repr(served)).replace('HEADER', repr(header))
                       .replace('FIXTURE', repr(str(TURNS/'testdata/codex'/fixture))))
        cli.chmod(0o755)
        self.spec['agent']['cli_sha256'] = find.file_sha(cli)
        return find.run(self.spec, self.inputs, self.tmp/'out', cli)

    def test_answer_and_served_models_from_the_chain(self):
        verdict = self.run()
        assert (verdict['answer'], verdict['observed_models'], verdict['reroutes'], verdict['mismatches']) == ('yes', [MODEL], 0, 0)
        run1 = json.loads((self.tmp/'out/run-1-verdict').read_text())
        assert run1['model_calls'] == [{'requested_model': MODEL, 'response_model': MODEL, 'status': 200,
                                        'openai_model': None, 'event_openai_model': []}]
        head = (self.tmp/'out/dashcam-head').read_text().strip()
        log = dashcam.verify(self.tmp/'out/dashcam-chain', head)
        assert len(list(dashcam.model_calls(log))) == 3
        bound = find.report(b'{}', self.tmp/'out')
        (self.tmp/'out/dashcam-head').write_text('0'*64)
        assert find.report(b'{}', self.tmp/'out') != bound

    def test_served_model_mismatch_fails(self):
        with pytest.raises(ValueError, match='served model differs'):
            self.run(served='gpt-5.2')

    def test_missing_response_model_is_a_mismatch_even_when_a_header_names_the_pin(self):
        with pytest.raises(ValueError, match='served model differs'):
            self.run(served=None, header=MODEL)

    def test_reroute_fails(self):
        with pytest.raises(ValueError, match='served model differs'):
            self.run(served=None, header='gpt-5.2', fixture='codex-exec-reroute.jsonl')

    def test_reroutes_counted_when_the_request_says_so(self):
        self.spec['agent']['count_reroutes'] = True
        verdict = self.run(served=None, header='gpt-5.2', fixture='codex-exec-reroute.jsonl')
        assert (verdict['answer'], verdict['reroutes'], verdict['mismatches'], verdict['observed_models']) == ('yes', 3, 3, [])

    def test_settings_naming_a_provider_refused(self):
        self.spec['agent']['settings'] = {'web_search': 'disabled', 'model_providers.sentinel.base_url': 'http://elsewhere'}
        with pytest.raises(ValueError, match='agent.settings'):
            self.run()

    def test_codex_command_points_at_the_sentinel_over_http(self):
        argv = find.codex_command('codex', self.spec['agent'], 'q', 'http://sentinel:8100/tok')
        assert 'model_providers.sentinel.base_url="http://sentinel:8100/tok/backend-api/codex"' in argv
        assert 'model_providers.sentinel.supports_websockets=false' in argv
        assert 'web_search="disabled"' in argv
