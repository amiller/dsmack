"""Sentinel auth mode `chatgpt-subscription`: carry Codex's ChatGPT-login traffic to chatgpt.com.

Codex runs with a custom provider whose base_url is http://<sentinel>/<token>/backend-api/codex and
supports_websockets=false, so each model call is one POST .../responses with an SSE body. The sentinel
accepts only paths under /backend-api/codex/ and forwards them verbatim to the provider route. The
credential is a Codex auth.json (`codex login`, file store); its access token and account id are set
upstream as `Authorization: Bearer` and `chatgpt-account-id`, and never reach the agent.

Refresh follows codex-rs 0.177.4 (login/src/auth/manager.rs, login/src/oauth/client.rs): when the access
token's JWT exp is within 5 minutes, or a call returns 401, POST {issuer}/oauth/token with the JSON body
{client_id, grant_type: refresh_token, refresh_token, refresh_reason}. The issuer and client id come from
tokens.oauth_provenance, or Codex's defaults when the login predates it. The reply's access_token and any
rotated refresh_token replace the in-memory ones.
"""
import base64
import json
import threading
import time
from urllib.parse import urlsplit

from .sentinel import (FORBIDDEN_REQUEST_HEADERS, HOP_BY_HOP, MAX_RESPONSE_BYTES, UPSTREAM_CONNECT_TIMEOUT_S,
                       UPSTREAM_TOTAL_TIMEOUT_S, RunSentinel, SentinelError, provider_connection)

PREFIX = '/backend-api/codex/'
ISSUER = 'https://auth.openai.com'
CLIENT_ID = 'app_EMoamEEZ73f0CkXaXp7hrann'
REFRESH_WINDOW_S = 300
# Replaced upstream-side; accept-encoding is pinned to identity so the recorded SSE body is plain text.
DROPPED = set(FORBIDDEN_REQUEST_HEADERS) | HOP_BY_HOP | {'chatgpt-account-id', 'accept-encoding'}


def jwt_exp(token):
    payload = token.split('.')[1]
    return json.loads(base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4)))['exp']


def exchange(origin, ca_bundle, method, path, body, headers):
    host = urlsplit(origin).netloc
    conn = provider_connection(host, ca_bundle, UPSTREAM_CONNECT_TIMEOUT_S)
    watchdog = threading.Timer(UPSTREAM_TOTAL_TIMEOUT_S, conn.close)
    watchdog.daemon = True
    watchdog.start()
    try:
        conn.request(method, path, body=body, headers={**headers, 'Host': host})
        resp = conn.getresponse()
        payload = resp.read(MAX_RESPONSE_BYTES + 1)
        return resp.status, {k: v for k, v in resp.getheaders() if k.lower() not in HOP_BY_HOP}, payload
    finally:
        watchdog.cancel()
        conn.close()


class ChatgptSentinel(RunSentinel):
    def __init__(self, run_id, token, provider_route, ca_bundle, auth_json):
        super().__init__(run_id=run_id, token=token, provider_route=provider_route, ca_bundle=ca_bundle, credential=None)
        tokens = json.loads(auth_json)['tokens']
        self.access, self.refresh_token, self.account = tokens['access_token'], tokens['refresh_token'], tokens['account_id']
        provenance = tokens.get('oauth_provenance') or {'issuer': ISSUER, 'client_id': CLIENT_ID}
        self.issuer, self.client_id = provenance['issuer'].rstrip('/'), provenance['client_id']
        self.refresh_lock = threading.Lock()

    def refresh(self, reason, stale):
        with self.refresh_lock:
            if self.access != stale:
                return
            body = json.dumps({'client_id': self.client_id, 'grant_type': 'refresh_token',
                               'refresh_token': self.refresh_token, 'refresh_reason': reason}, sort_keys=True).encode()
            status, _, payload = exchange(self.issuer, self.ca_bundle, 'POST', '/oauth/token', body,
                                          {'Content-Type': 'application/json', 'Accept': 'application/json'})
            if status != 200:
                raise SentinelError('token refresh returned HTTP %d' % status)
            reply = json.loads(payload)
            self.access = reply['access_token']
            self.refresh_token = reply.get('refresh_token') or self.refresh_token
            self.log('access token refreshed (%s)' % reason)

    def _upstream_request(self, method, client_path_after_token, headers, body):
        if not client_path_after_token.startswith(PREFIX):
            return 404, {'content-type': 'application/json'}, b'{"error":{"type":"not_found"}}'
        access = self.access
        if jwt_exp(access) <= time.time() + REFRESH_WINDOW_S:
            self.refresh('proactive_expiry', access)
        forward = {k: v for k, v in headers.items() if k.lower() not in DROPPED}
        forward['Accept-Encoding'] = 'identity'
        for attempt in (1, 2):
            access = self.access
            status, hdrs, payload = exchange(self.provider_route, self.ca_bundle, method, client_path_after_token, body,
                                             {**forward, 'Authorization': 'Bearer ' + access, 'chatgpt-account-id': self.account})
            if status != 401 or attempt == 2:
                break
            self.refresh('unauthorized_recovery', access)
        if len(payload) > MAX_RESPONSE_BYTES:
            return 502, {'content-type': 'application/json'}, b'{"error":{"type":"upstream_too_large"}}'
        return status, hdrs, payload
