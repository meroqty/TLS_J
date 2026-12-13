import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import ssl
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt

SECRET = os.environ['JWT_SECRET']
if len(SECRET.encode()) < 32:
    raise ValueError('JWT_SECRET must be at least 32 bytes')
ISSUER = 'https://localhost:8443'
AUDIENCE = 'lab-api'
CLIENT_ID = 'lab-client'
REDIRECT_URI = 'http://127.0.0.1:8765/callback'
CODES = {}
USERS = {}
for username, role in [('admin', 'admin'), ('user', 'user')]:
    salt = secrets.token_bytes(16)
    password = os.environ[username.upper() + '_PASSWORD'].encode()
    USERS[username] = (role, salt, hashlib.scrypt(password, salt=salt, n=2**14, r=8, p=1))


def authenticate(username, password):
    if not isinstance(username, str) or not isinstance(password, str) or len(password) > 1024:
        return None
    if username not in USERS:
        return None
    role, salt, expected = USERS[username]
    actual = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return role if hmac.compare_digest(actual, expected) else None


def issue_token(username, role, scope):
    now = int(time.time())
    return jwt.encode({'sub': username, 'role': role, 'scope': scope, 'iss': ISSUER,
                       'aud': AUDIENCE, 'iat': now, 'exp': now + 300}, SECRET, algorithm='HS256')


class Handler(BaseHTTPRequestHandler):
    def respond(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(body)))
        if status == 401:
            self.send_header('WWW-Authenticate', 'Bearer')
        self.end_headers()
        self.wfile.write(body)

    def read_body(self):
        size = int(self.headers.get('Content-Length', '0'))
        if not 0 < size <= 8192:
            raise ValueError('invalid length')
        raw = self.rfile.read(size)
        if self.headers.get_content_type() == 'application/json':
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError('object required')
            return data
        if self.headers.get_content_type() == 'application/x-www-form-urlencoded':
            fields = parse_qs(raw.decode(), strict_parsing=True)
            if any(len(v) != 1 for v in fields.values()):
                raise ValueError('duplicate parameter')
            return {k: v[0] for k, v in fields.items()}
        raise ValueError('invalid content type')

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        if path == '/authorize':
            fields = parse_qs(url.query)
            names = ('response_type', 'client_id', 'redirect_uri', 'scope', 'state', 'code_challenge', 'code_challenge_method')
            if any(len(fields.get(name, [])) != 1 for name in names):
                return self.respond(400, {'error': 'invalid request'})
            hidden = ''.join(f'<input type="hidden" name="{name}" value="{html.escape(fields[name][0], quote=True)}">' for name in names)
            body = ('<!doctype html><meta charset="utf-8"><title>Lab authorization</title>'
                    '<h1>Authorize lab-client</h1><p>Requested access: profile</p>'
                    '<form method="post" action="/authorize">' + hidden +
                    '<label>Username <input name="username" required></label><br>'
                    '<label>Password <input name="password" type="password" required></label><br>'
                    '<button name="consent" value="yes">Allow</button>'
                    '<button name="consent" value="no">Deny</button></form>').encode()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Security-Policy', "default-src 'none'; form-action 'self'; frame-ancestors 'none'")
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path not in ('/profile', '/admin'):
            return self.respond(404, {'error': 'not found'})
        header = self.headers.get('Authorization', '')
        if not header.startswith('Bearer '):
            return self.respond(401, {'error': 'no token'})
        try:
            claims = jwt.decode(header[7:], SECRET, algorithms=['HS256'], issuer=ISSUER,
                                audience=AUDIENCE, options={'require': ['sub', 'role', 'scope', 'exp', 'iat', 'iss', 'aud']})
        except jwt.InvalidTokenError:
            return self.respond(401, {'error': 'bad token'})
        if not isinstance(claims['scope'], str) or 'profile' not in claims['scope'].split():
            return self.respond(403, {'error': 'forbidden'})
        if path == '/admin' and (claims['role'] != 'admin' or 'admin' not in claims['scope'].split()):
            return self.respond(403, {'error': 'forbidden'})
        self.respond(200, {'sub': claims['sub'], 'role': claims['role']})

    def do_POST(self):
        try:
            data = self.read_body()
        except (ValueError, UnicodeError):
            return self.respond(400, {'error': 'invalid request'})
        path = urlsplit(self.path).path
        if path == '/login':
            username = data.get('username')
            role = authenticate(username, data.get('password'))
            if not role:
                return self.respond(401, {'error': 'invalid credentials'})
            scope = 'profile admin' if role == 'admin' else 'profile'
            return self.respond(200, {'access_token': issue_token(username, role, scope), 'token_type': 'Bearer', 'expires_in': 300})
        if path == '/authorize':
            challenge = data.get('code_challenge', '')
            state = data.get('state', '')
            if (data.get('client_id') != CLIENT_ID or data.get('redirect_uri') != REDIRECT_URI
                    or data.get('response_type') != 'code' or data.get('scope') != 'profile'
                    or data.get('code_challenge_method') != 'S256' or not isinstance(challenge, str)
                    or not re.fullmatch(r'[A-Za-z0-9_-]{43}', challenge) or not isinstance(state, str)
                    or not 16 <= len(state) <= 128):
                return self.respond(400, {'error': 'invalid authorization request'})
            username = data.get('username')
            role = authenticate(username, data.get('password'))
            if not role:
                return self.respond(401, {'error': 'invalid credentials'})
            if data.get('consent') != 'yes':
                return self.respond(403, {'error': 'access denied'})
            now = time.time()
            for key, value in list(CODES.items()):
                if value['expires'] <= now:
                    del CODES[key]
            code = secrets.token_urlsafe(32)
            CODES[code] = {'sub': username, 'role': role, 'challenge': challenge, 'expires': now + 60}
            self.send_response(303)
            self.send_header('Location', REDIRECT_URI + '?' + urlencode({'code': code, 'state': state}))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        if path == '/token':
            if (data.get('grant_type') != 'authorization_code' or data.get('client_id') != CLIENT_ID
                    or data.get('redirect_uri') != REDIRECT_URI):
                return self.respond(400, {'error': 'invalid request'})
            code, verifier = data.get('code'), data.get('code_verifier')
            if not isinstance(code, str) or not isinstance(verifier, str) or not re.fullmatch(r'[A-Za-z0-9._~-]{43,128}', verifier):
                return self.respond(400, {'error': 'invalid grant'})
            record = CODES.get(code)
            actual = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
            if not record or record['expires'] <= time.time() or not hmac.compare_digest(record['challenge'], actual):
                return self.respond(400, {'error': 'invalid grant'})
            del CODES[code]
            return self.respond(200, {'access_token': issue_token(record['sub'], record['role'], 'profile'), 'token_type': 'Bearer', 'expires_in': 300})
        self.respond(404, {'error': 'not found'})

    def log_message(self, format, *args):
        pass


if __name__ == '__main__':
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain('certs/server.crt', 'certs/server.key')
    with HTTPServer(('127.0.0.1', 8443), Handler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        print('HTTPS server: ' + ISSUER, flush=True)
        server.serve_forever()
