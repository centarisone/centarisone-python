import datetime
import ipaddress
import socket
import ssl
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from fake_issuer import Answer, FakeIssuer, private_key

from centarisone.core import AnswerTooLarge, HttpTransport, InvalidArgument, Unavailable

LIMIT = 1024 * 1024


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
@pytest.mark.parametrize("method", ["get", "post_form", "post_json_bearer"])
def test_no_redirect_is_followed(issuer, status, method):
    issuer.answers["/a"] = Answer(status, "", {"Location": f"{issuer.url}/b"})
    args = {"get": (), "post_form": ({"a": "b"}, "Basic x"), "post_json_bearer": ("t", "{}")}[method]
    assert getattr(HttpTransport(), method)(f"{issuer.url}/a", *args) == (status, "")
    assert [r.path for r in issuer.requests] == ["/a"]


def test_a_server_that_never_finishes_is_given_up(issuer):
    issuer.answers["/a"] = Answer(how="trickle")
    started = time.monotonic()
    with pytest.raises(Unavailable, match="TimeoutError"):
        HttpTransport(timeout_secs=0.4).get(f"{issuer.url}/a")
    assert time.monotonic() - started < 3


def test_the_largest_answer(issuer):
    issuer.answers["/a"] = Answer(200, "x" * LIMIT)
    assert len(HttpTransport().get(f"{issuer.url}/a")[1]) == LIMIT
    issuer.answers["/a"] = Answer(200, "x" * (LIMIT + 1))
    with pytest.raises(AnswerTooLarge):
        HttpTransport().get(f"{issuer.url}/a")


def test_an_answer_that_is_cut_off(issuer):
    issuer.answers["/a"] = Answer(200, "half", {"Content-Length": "8"})
    with pytest.raises(Unavailable):
        HttpTransport().get(f"{issuer.url}/a")


def test_the_proxy_of_the_environment_is_not_used(issuer, monkeypatch):
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
    issuer.answers["/a"] = Answer(200, "here")
    assert HttpTransport().get(f"{issuer.url}/a") == (200, "here")


@pytest.mark.parametrize(
    "url", ["file:///etc/hosts", "ftp://x/", "x", "http://", "http://a@b/", "http://a/\n"]
)
def test_other_addresses(url):
    with pytest.raises(InvalidArgument):
        HttpTransport().get(url)


@pytest.mark.parametrize("timeout", [0, -1, float("nan")])
def test_there_is_always_a_time_limit(timeout):
    with pytest.raises(InvalidArgument):
        HttpTransport(timeout)


def test_a_header_that_cannot_be_sent_is_not_quoted(issuer):
    with pytest.raises(Unavailable) as refused:
        HttpTransport().post_json_bearer(f"{issuer.url}/a", "secret\nX: 1", "{}")
    assert "secret" not in str(refused.value)
    assert refused.value.__context__ is None


@pytest.fixture
def certificate(tmp_path):
    """A certificate for 127.0.0.1, signed by itself and good for one hour."""
    key, now = private_key("tls"), datetime.datetime.now(datetime.UTC)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "127.0.0.1")])
    address = x509.IPAddress(ipaddress.ip_address("127.0.0.1"))
    made = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([address]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    file = tmp_path / "server.crt"
    file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + made.public_bytes(serialization.Encoding.PEM)
    )
    return file


@pytest.fixture
def tls_issuer(certificate):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate)
    with FakeIssuer(context) as running:
        yield running


def test_tls_with_a_trusted_certificate(tls_issuer, certificate, monkeypatch):
    monkeypatch.setenv("SSL_CERT_FILE", str(certificate))
    tls_issuer.answers["/a"] = Answer(200, "here")
    assert HttpTransport().get(f"{tls_issuer.url}/a") == (200, "here")
    tls_issuer.answers["/a"] = Answer(how="trickle")
    started = time.monotonic()
    with pytest.raises(Unavailable, match="TimeoutError"):
        HttpTransport(timeout_secs=0.4).get(f"{tls_issuer.url}/a")
    assert time.monotonic() - started < 3


def test_tls_with_an_untrusted_certificate_sends_nothing(tls_issuer):
    with pytest.raises(Unavailable, match="SSLCertVerificationError"):
        HttpTransport().post_form(f"{tls_issuer.url}/a", {"code": "x"})
    assert tls_issuer.requests == []


def test_one_time_limit_for_all_addresses(monkeypatch):
    def never_answers(self, address):
        time.sleep(self.gettimeout())
        raise TimeoutError

    address = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 9))
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [address] * 5)
    monkeypatch.setattr(socket.socket, "connect", never_answers)
    started = time.monotonic()
    with pytest.raises(Unavailable) as refused:
        HttpTransport(timeout_secs=0.6).post_form("http://127.0.0.1:9/a", {"code": "x"})
    assert 0.5 < time.monotonic() - started < 2  # 3 seconds when each has the whole limit
    assert not refused.value.request_sent


def test_the_next_address_is_tried(issuer, monkeypatch):
    port = issuer.server.server_port
    dead = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 1))
    alive = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [dead, alive])
    issuer.answers["/a"] = Answer(200, "here")
    assert HttpTransport().get(f"{issuer.url}/a") == (200, "here")


def test_an_address_that_never_answers_leaves_time_for_the_next(issuer, monkeypatch):
    port = issuer.server.server_port
    connect = socket.socket.connect

    def silent(self, address):
        if address[1] == 9:
            time.sleep(self.gettimeout())
            raise TimeoutError
        connect(self, address)

    addresses = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p)) for p in (9, port)]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: addresses)
    monkeypatch.setattr(socket.socket, "connect", silent)
    issuer.answers["/a"] = Answer(200, "here")
    assert HttpTransport(timeout_secs=1).get(f"{issuer.url}/a") == (200, "here")


def test_a_tls_handshake_that_never_ends_is_given_up():
    with socket.socket() as silent:
        silent.bind(("127.0.0.1", 0))
        silent.listen(5)
        started = time.monotonic()
        with pytest.raises(Unavailable, match="TimeoutError") as refused:
            HttpTransport(timeout_secs=0.4).get(f"https://127.0.0.1:{silent.getsockname()[1]}/a")
        assert time.monotonic() - started < 3
        assert not refused.value.request_sent


def test_whether_the_request_went_out(issuer):
    issuer.answers["/a"] = Answer(how="drop")
    with pytest.raises(Unavailable) as refused:
        HttpTransport().post_form(f"{issuer.url}/a", {"code": "x"})
    assert refused.value.request_sent
    with pytest.raises(Unavailable) as refused:
        HttpTransport().post_form("http://127.0.0.1:1/a", {"code": "x"})
    assert not refused.value.request_sent
