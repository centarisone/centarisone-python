"""An issuer on loopback that behaves as Centarisone does: a code and a refresh token work once,
PKCE and HTTP Basic are checked, and tokens are signed with its own key."""

import base64
import functools
import hashlib
import json
import secrets
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, unquote_plus, urlencode, urlsplit

import jwt as pyjwt
from cryptography.hazmat.primitives.asymmetric import rsa

PROJECT = "1234567890123456"
CLIENT_ID = f"{PROJECT}-abc.app-client.centarisone.com"
CLIENT_SECRET = "s3cret:+/ %"
DESKTOP_CLIENT_ID = f"{PROJECT}-desktop.app-client.centarisone.com"
PERSON = "1000000000000001"


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


@functools.cache
def private_key(name="main"):
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def jwk(key, kid):
    numbers = key.public_key().public_numbers()
    return {
        "kid": kid,
        "kty": "RSA",
        "alg": "RS256",
        "use": "sig",
        "n": b64url(numbers.n.to_bytes(256, "big")),
        "e": "AQAB",
    }


@dataclass
class Request:
    method: str
    path: str
    headers: dict
    form: dict
    body: str


@dataclass
class Answer:
    status: int = 200
    body: str = ""
    headers: dict = field(default_factory=dict)
    # "" answers as told; "drop" hangs up; "trickle" sends a byte now and then for ever.
    how: str = ""


class FakeIssuer:
    def __init__(self, tls=None):
        self.requests = []
        # Path to an `Answer` that is given in place of the real one.
        self.answers = {}
        self.kid = "key-1"
        self.published = [jwk(private_key(), "key-1")]
        self.id_changes, self.access_changes = {}, {}
        self.id_typ, self.access_typ = "JWT", "at+jwt"
        self.codes, self.refresh_tokens, self.revoked = {}, {}, []
        self.document_changes = {}
        self.same_refresh_token = False
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                outer._handle(self, "")

            def do_POST(self):
                outer._handle(self, self.rfile.read(int(self.headers["Content-Length"])).decode())

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.stopping = threading.Event()
        if tls is not None:
            # Without the handshake on accept, a client that gives up cannot stop the server.
            self.server.socket = tls.wrap_socket(
                self.server.socket, server_side=True, do_handshake_on_connect=False
            )
            # A refused handshake is part of the tests, not something to print.
            self.server.handle_error = lambda *_: None
        self.url = f"{'https' if tls else 'http'}://127.0.0.1:{self.server.server_port}"

    def __enter__(self):
        self.thread = threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stopping.set()
        self.server.shutdown()
        self.server.server_close()

    def sent_to(self, path):
        return [r for r in self.requests if r.path == path]

    def token_requests(self):
        return self.sent_to("/oauth/v2/token")

    def _handle(self, http, body):
        path = urlsplit(http.path).path
        form = (
            dict(parse_qsl(body, keep_blank_values=True)) if "form" in http.headers.get_content_type() else {}
        )
        request = Request(http.command, path, dict(http.headers), form, body)
        self.requests.append(request)
        answer = self.answers.get(path) or self._answer(request)
        try:
            self._send(http, answer)
        except OSError:
            http.close_connection = True

    def _send(self, http, answer):
        if answer.how == "drop":
            http.close_connection = True
            return
        http.send_response(answer.status)
        for name, value in answer.headers.items():
            http.send_header(name, value)
        if answer.how == "trickle":
            http.end_headers()
            while not self.stopping.wait(0.05):
                http.wfile.write(b" ")
                http.wfile.flush()
            return
        data = answer.body.encode()
        if "Content-Length" not in answer.headers:
            http.send_header("Content-Length", str(len(data)))
        http.end_headers()
        http.wfile.write(data)

    def _answer(self, request):
        match request.path:
            case "/.well-known/openid-configuration":
                return self._json(self.document())
            case "/oauth/v2/keys":
                return self._json({"keys": self.published})
            case "/oauth/v2/token":
                return self._token(request)
            case "/oauth/v2/revoke":
                if self._client_of(request) is None:
                    return self._json({"error": "invalid_client"}, 401)
                self.revoked.append(request.form["token"])
                return Answer()
        return Answer(404)

    def document(self):
        document = {
            "issuer": self.url,
            "authorization_endpoint": f"{self.url}/oauth/v2/authorize",
            "token_endpoint": f"{self.url}/oauth/v2/token",
            "jwks_uri": f"{self.url}/oauth/v2/keys",
            "revocation_endpoint": f"{self.url}/oauth/v2/revoke",
            "end_session_endpoint": f"{self.url}/oidc/v1/end_session",
        }
        return {k: v for k, v in (document | self.document_changes).items() if v is not None}

    @staticmethod
    def _json(value, status=200):
        return Answer(status, json.dumps(value), {"Content-Type": "application/json"})

    def authorize(self, url):
        """What the browser does: opens the address, signs in, and comes back with a query."""
        assert url.startswith(f"{self.url}/oauth/v2/authorize?")
        asked = dict(parse_qsl(urlsplit(url).query, strict_parsing=True))
        assert asked["response_type"] == "code"
        assert asked["code_challenge_method"] == "S256"
        code = f"code-{secrets.token_urlsafe(16)}"
        self.codes[code] = asked
        return dict(parse_qsl(urlencode({"code": code, "state": asked["state"], "iss": self.url})))

    @staticmethod
    def _client_of(request):
        scheme, _, value = request.headers.get("Authorization", "").partition(" ")
        if scheme != "Basic":
            return (
                request.form.get("client_id") if request.form.get("client_id") == DESKTOP_CLIENT_ID else None
            )
        client_id, _, secret = base64.b64decode(value).decode().partition(":")
        ok = (unquote_plus(client_id), unquote_plus(secret)) == (CLIENT_ID, CLIENT_SECRET)
        return CLIENT_ID if ok else None

    def _token(self, request):
        form, client_id = request.form, self._client_of(request)
        if client_id is None:
            return self._json({"error": "invalid_client"}, 401)
        if form["grant_type"] == "client_credentials":
            token = self.access_token(client_id, client_id, scope="", sid="")
            return self._json({"access_token": token, "token_type": "Bearer", "expires_in": 900, "scope": ""})
        if form["grant_type"] == "refresh_token":
            scope = self.refresh_tokens.pop(form["refresh_token"], None)
            if scope is None:
                return self._json({"error": "invalid_grant"}, 400)
            answer = self._tokens(client_id, scope, None)
            if self.same_refresh_token:
                body = json.loads(answer.body) | {"refresh_token": form["refresh_token"]}
                return self._json(body)
            return answer
        asked = self.codes.pop(form["code"], None)
        challenge = b64url(hashlib.sha256(form["code_verifier"].encode()).digest())
        if asked is None or (asked["client_id"], asked["redirect_uri"], asked["code_challenge"]) != (
            client_id,
            form["redirect_uri"],
            challenge,
        ):
            return self._json({"error": "invalid_grant"}, 400)
        return self._tokens(client_id, asked["scope"], asked["nonce"])

    def _tokens(self, client_id, scope, nonce):
        body = {
            "access_token": self.access_token(client_id, PERSON, scope=scope),
            "token_type": "Bearer",
            "expires_in": 900,
            "scope": scope,
        }
        if nonce is not None:
            body["id_token"] = self.id_token(client_id, nonce)
        if "offline_access" in scope.split():
            body["refresh_token"] = f"refresh-{secrets.token_urlsafe(16)}"
            self.refresh_tokens[body["refresh_token"]] = scope
        return self._json(body)

    def id_token(self, client_id, nonce):
        now = int(time.time())
        claims = {
            "iss": self.url,
            "sub": PERSON,
            "aud": client_id,
            "exp": now + 900,
            "iat": now,
            "auth_time": now,
            "sid": "sid0000000000000000001",
            "nonce": nonce,
            "email": "person@example.com",
            "organizations": [{"organization_number": "2000000000000001", "slug": "one", "name": "One"}],
        }
        return self.sign(claims | self.id_changes, self.id_typ)

    def access_token(self, client_id, subject, scope="openid", sid="sid0000000000000000001"):
        now = int(time.time())
        claims = {
            "iss": self.url,
            "sub": subject,
            "aud": PROJECT,
            "exp": now + 900,
            "iat": now,
            "jti": secrets.token_hex(11),
            "client_id": client_id,
            "scope": scope,
            "sid": sid,
            "roles": [],
            "permissions": [],
        }
        return self.sign(claims | self.access_changes, self.access_typ)

    def sign(self, claims, typ, key=None):
        claims = {k: v for k, v in claims.items() if v is not None}
        return pyjwt.encode(claims, key or private_key(), "RS256", headers={"kid": self.kid, "typ": typ})
