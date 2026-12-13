import base64
import hashlib
import os
import secrets
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import requests
import jwt

BASE = 'https://localhost:8443'
CA = 'certs/ca.crt'
REDIRECT = 'http://127.0.0.1:8765/callback'
ENV = dict(os.environ, JWT_SECRET=secrets.token_urlsafe(48), ADMIN_PASSWORD=secrets.token_urlsafe(24), USER_PASSWORD=secrets.token_urlsafe(24))


def require(condition, label):
    if not condition:
        raise RuntimeError(label)
    print(label + ': OK', flush=True)


def run_tcp(transport, port, hostname='localhost', expected=True):
    with subprocess.Popen(['./tcp', 'server', transport, str(port)], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True) as server:
        try:
            if not server.stdout.readline().startswith('Listening'):
                raise RuntimeError('TCP server startup failed')
            client = subprocess.run(['./tcp', 'client', transport, str(port), hostname], capture_output=True, text=True, timeout=10)
            output = server.communicate(timeout=10)[0]
            print(client.stdout + client.stderr + output, end='')
            require((client.returncode == 0) == expected, transport + ' / ' + hostname)
            if expected:
                require('Received: Hello from server' in client.stdout and 'Received: Hello from client' in output, 'TCP exchange')
            else:
                require('certificate verify failed' in client.stderr, 'Certificate rejected')
        finally:
            if server.poll() is None:
                server.kill()


def run_https():
    with requests.Session() as session:
        session.verify = CA
        session.trust_env = False
        def post(path, **kwargs):
            return session.post(BASE + path, timeout=5, **kwargs)

        def get(path, token=None):
            headers = {'Authorization': 'Bearer ' + token} if token else {}
            return session.get(BASE + path, headers=headers, timeout=5)

        require(get('/profile').status_code == 401, 'JWT missing 401')
        require(post('/login', json={'username': 'admin', 'password': 'wrong'}).status_code == 401, 'Wrong password 401')
        admin = post('/login', json={'username': 'admin', 'password': ENV['ADMIN_PASSWORD']}).json()['access_token']
        user = post('/login', json={'username': 'user', 'password': ENV['USER_PASSWORD']}).json()['access_token']
        require(get('/admin', admin).status_code == 200, 'Admin JWT 200')
        require(get('/admin', user).status_code == 403, 'User JWT 403')
        require(get('/profile', user).status_code == 200, 'User profile 200')
        require(get('/profile', 'invalid').status_code == 401, 'Invalid JWT 401')
        expired = jwt.encode({'sub': 'user', 'role': 'user', 'scope': 'profile', 'exp': 1, 'iat': 0,
                              'iss': BASE, 'aud': 'lab-api'}, ENV['JWT_SECRET'], algorithm='HS256')
        require(get('/profile', expired).status_code == 401, 'Expired JWT 401')

        verifier = secrets.token_urlsafe(48)
        state = secrets.token_urlsafe(24)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
        received = {}

        class Callback(BaseHTTPRequestHandler):
            def do_GET(self):
                url = urlsplit(self.path)
                params = parse_qs(url.query)
                if url.path != '/callback' or params.get('state') != [state] or len(params.get('code', [])) != 1:
                    self.send_error(400)
                    return
                received['code'] = params['code'][0]
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'Authorization complete')

            def log_message(self, format, *args):
                pass

        with HTTPServer(('127.0.0.1', 8765), Callback) as callback:
            callback.timeout = 5
            browser = threading.Thread(target=callback.handle_request, daemon=True)
            browser.start()
            auth = {'response_type': 'code', 'client_id': 'lab-client', 'redirect_uri': REDIRECT,
                    'scope': 'profile', 'state': state, 'code_challenge': challenge, 'code_challenge_method': 'S256'}
            require(session.get(BASE + '/authorize', params=auth, timeout=5).status_code == 200, 'OAuth authorization form 200')
            response = post('/authorize', data=dict(auth, username='user', password=ENV['USER_PASSWORD'], consent='yes'), allow_redirects=False)
            require(response.status_code == 303, 'OAuth authorization 303')
            require(response.headers['Location'].startswith(REDIRECT + '?'), 'OAuth redirect URI')
            require(session.get(response.headers['Location'], timeout=5).status_code == 200, 'OAuth callback and state')
            browser.join(5)
        fields = {'grant_type': 'authorization_code', 'client_id': 'lab-client', 'redirect_uri': REDIRECT,
                  'code': received['code'], 'code_verifier': verifier}
        require(post('/token', data=dict(fields, code_verifier=secrets.token_urlsafe(48))).status_code == 400, 'OAuth PKCE mismatch 400')
        response = post('/token', data=fields)
        require(response.status_code == 200, 'OAuth token 200')
        token = response.json()['access_token']
        require(get('/profile', token).status_code == 200, 'OAuth API access 200')
        require(get('/admin', token).status_code == 403, 'OAuth limited scope 403')
        require(post('/token', data=fields).status_code == 400, 'OAuth code single use 400')


if __name__ == '__main__':
    run_tcp('plain', 18080)
    run_tcp('tls', 8444)
    run_tcp('tls', 8444, 'wrong.local', False)
    with subprocess.Popen(['python3', 'server.py'], env=ENV, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) as server:
        try:
            if not server.stdout.readline().startswith('HTTPS server:'):
                raise RuntimeError('HTTPS server startup failed')
            result = subprocess.run(['openssl', 's_client', '-connect', '127.0.0.1:8443', '-servername', 'localhost',
                                     '-verify_hostname', 'localhost', '-verify_return_error', '-CAfile', CA, '-brief'],
                                    input='', capture_output=True, text=True, timeout=10)
            print(result.stdout + result.stderr, end='')
            require(result.returncode == 0 and 'Verification: OK' in result.stderr + result.stdout, 'OpenSSL certificate verification')
            run_https()
        finally:
            server.terminate()
            server.wait(timeout=10)
    print('All checks passed')
