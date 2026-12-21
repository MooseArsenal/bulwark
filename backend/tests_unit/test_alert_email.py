"""
Email alerts, with no external service.

Two layers:

  * what Bulwark hands to the mail library (recipients, subject, body,
    connection settings), with the library's send() replaced by a recorder;
  * the real aiosmtplib talking to a small SMTP server that lives in the test,
    over a real STARTTLS handshake, so an upgrade of the library that changes
    its behaviour on the wire fails here instead of in production.

The wire tests also pin down the two properties that keep the SMTP password
safe: it is never sent before the connection is encrypted, and never to a
server whose certificate is not trusted.
"""
import asyncio
import base64
import datetime
import inspect
import ipaddress
import ssl
from email import message_from_bytes, policy
from types import SimpleNamespace

import aiosmtplib
import pytest
import pytest_asyncio
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from structlog.testing import capture_logs

from app.services import alerting

SMTP_USER = "alerts@bulwark.test"
# Not a real credential: it only ever travels to the server inside this test.
SMTP_PASS = "test-only-" + "smtp-pass"


def scan(target="shop.example.com", risk=72.4, scan_type="full"):
    return SimpleNamespace(target=target, risk_score=risk, scan_type=SimpleNamespace(value=scan_type))


def finding(title, severity="HIGH"):
    return SimpleNamespace(title=title, severity=SimpleNamespace(value=severity))


def use_settings(monkeypatch, **overrides):
    values = dict(smtp_host="127.0.0.1", smtp_port=587, smtp_user=SMTP_USER,
                  smtp_password=SMTP_PASS, smtp_from="noreply@bulwark.test")
    values.update(overrides)
    monkeypatch.setattr(alerting, "settings", SimpleNamespace(**values))


@pytest.fixture
def sent(monkeypatch):
    """Replace the library's send() and record what Bulwark passed to it."""
    calls = []

    async def record(message, **kwargs):
        calls.append((message, kwargs))

    monkeypatch.setattr(alerting.aiosmtplib, "send", record)
    use_settings(monkeypatch)
    return calls


# ── what Bulwark asks the mail library to do ──────────────────────

async def test_nothing_is_sent_when_smtp_is_not_configured(sent, monkeypatch):
    use_settings(monkeypatch, smtp_user="")
    with capture_logs() as logs:
        await alerting._send_email("soc@example.com", scan(), [finding("Open admin panel")])
    assert sent == []
    assert [log["event"] for log in logs] == ["alert.email_skipped"]


async def test_the_message_names_the_target_and_lists_the_findings(sent):
    findings = [finding("SQL injection in /search", "CRITICAL"), finding("TLS 1.0 enabled", "HIGH")]
    await alerting._send_email("soc@example.com", scan(), findings)
    (message, kwargs), = sent
    assert message["To"] == "soc@example.com"
    assert message["From"] == "noreply@bulwark.test"
    assert message["Subject"] == "[Bulwark] Scan Alert — shop.example.com (2 findings)"
    body = message.get_content()
    assert "Target:     shop.example.com" in body
    assert "Scan type:  FULL" in body
    assert "Risk score: 72/100" in body
    assert "[CRITICAL] SQL injection in /search" in body
    assert "[HIGH] TLS 1.0 enabled" in body
    assert kwargs == dict(hostname="127.0.0.1", port=587, username=SMTP_USER,
                          password=SMTP_PASS, start_tls=True)


async def test_a_long_list_is_cut_to_ten_with_a_count_of_the_rest(sent):
    await alerting._send_email("soc@example.com", scan(), [finding(f"Finding {i}") for i in range(14)])
    body = sent[0][0].get_content()
    assert "Finding 9" in body and "Finding 10" not in body
    assert "... and 4 more" in body
    assert "(14 findings)" in sent[0][0]["Subject"]


@pytest.mark.parametrize("field", ["to", "target"])
async def test_a_line_break_cannot_add_a_header(sent, field):
    """A scan target or address carrying CR/LF must not become a Bcc: line."""
    hostile = "x@example.com\r\nBcc: attacker@example.net"
    to, target = (hostile, "shop.example.com") if field == "to" else ("soc@example.com", hostile)
    with pytest.raises(ValueError):
        await alerting._send_email(to, scan(target=target), [finding("Open admin panel")])
    assert sent == []


async def test_a_delivery_failure_is_logged_and_does_not_raise(monkeypatch):
    async def boom(message, **kwargs):
        raise aiosmtplib.SMTPConnectError("connection refused")

    monkeypatch.setattr(alerting.aiosmtplib, "send", boom)
    use_settings(monkeypatch)
    with capture_logs() as logs:
        await alerting._send_email("soc@example.com", scan(), [finding("Open admin panel")])
    assert [log["event"] for log in logs] == ["alert.email_failed"]
    assert SMTP_PASS not in str(logs)


def test_the_installed_library_accepts_the_arguments_bulwark_passes():
    """Fails on a library upgrade that renames or drops a send() argument."""
    inspect.signature(aiosmtplib.send).bind(
        object(), hostname="h", port=587, username="u", password="p", start_tls=True)


# ── the real library against a real (local) SMTP conversation ─────

class FakeSMTPServer:
    """A minimal SMTP server: enough of the protocol for one delivery."""

    def __init__(self, tls_context, offer_starttls=True):
        self.tls_context = tls_context
        self.offer_starttls = offer_starttls
        self.commands: list[tuple[bool, str]] = []     # (was the connection encrypted, line)
        self.messages: list[bytes] = []
        self.port = None
        self._server = None

    async def start(self):
        self._server = await asyncio.start_server(self._client, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]

    async def stop(self):
        self._server.close()
        await self._server.wait_closed()

    def lines(self, prefix):
        return [(tls, line) for tls, line in self.commands if line.upper().startswith(prefix)]

    async def _client(self, reader, writer):
        encrypted = False

        async def say(text):
            writer.write(text.encode() + b"\r\n")
            await writer.drain()

        try:
            await say("220 test ESMTP")
            while True:
                raw = await reader.readline()
                if not raw:
                    return
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                self.commands.append((encrypted, line))
                verb = line.split(" ", 1)[0].upper()
                if verb in ("EHLO", "HELO"):
                    if encrypted or not self.offer_starttls:
                        await say("250-test\r\n250 AUTH PLAIN")
                    else:
                        await say("250-test\r\n250 STARTTLS")
                elif verb == "STARTTLS" and self.offer_starttls:
                    await say("220 ready")
                    await writer.start_tls(self.tls_context)
                    encrypted = True
                elif verb == "AUTH":
                    await say("235 accepted")
                elif verb == "DATA":
                    await say("354 go ahead")
                    data = b""
                    while not data.endswith(b"\r\n.\r\n"):
                        chunk = await reader.readline()
                        if not chunk:
                            return
                        data += chunk
                    self.messages.append(data[:-5])
                    await say("250 queued")
                elif verb == "QUIT":
                    await say("221 bye")
                    return
                else:
                    await say("250 ok")
        except (ConnectionError, ssl.SSLError, OSError, asyncio.IncompleteReadError):
            return                                  # the client walked away
        finally:
            writer.close()


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    """A self-signed certificate for 127.0.0.1, valid for the test run."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "bulwark-test-smtp")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                           critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    folder = tmp_path_factory.mktemp("smtp-cert")
    cert_file, key_file = folder / "cert.pem", folder / "key.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert_file, key_file)
    return SimpleNamespace(server=server, trusting_client=ssl.create_default_context(cafile=str(cert_file)))


@pytest_asyncio.fixture
async def smtp(certificate, monkeypatch):
    server = FakeSMTPServer(certificate.server)
    await server.start()
    use_settings(monkeypatch, smtp_port=server.port)
    yield server
    await server.stop()


def trust_the_test_certificate(monkeypatch, certificate):
    """Bulwark validates the server certificate against the system store. The
    test server's certificate is self-signed, so the one thing changed here is
    which authorities the real send() trusts."""
    real_send = aiosmtplib.send

    async def send(message, **kwargs):
        return await real_send(message, tls_context=certificate.trusting_client, timeout=10, **kwargs)

    monkeypatch.setattr(alerting.aiosmtplib, "send", send)


async def test_an_alert_is_delivered_over_starttls(smtp, certificate, monkeypatch):
    trust_the_test_certificate(monkeypatch, certificate)
    with capture_logs() as logs:
        await alerting._send_email("soc@example.com", scan(),
                                   [finding("SQL injection in /search", "CRITICAL")])
    # Only failures are asserted on: other tests may have set the log level
    # above info, which would hide the success line.
    assert [log for log in logs if log["log_level"] != "info"] == [], logs

    (raw,) = smtp.messages
    message = message_from_bytes(raw, policy=policy.default)
    assert message["To"] == "soc@example.com"
    assert message["Subject"] == "[Bulwark] Scan Alert — shop.example.com (1 findings)"
    assert "[CRITICAL] SQL injection in /search" in message.get_content()
    assert "Fortify · Detect · Defend" in message.get_content()

    assert smtp.lines("MAIL FROM") and "noreply@bulwark.test" in smtp.lines("MAIL FROM")[0][1]
    assert smtp.lines("RCPT TO") and "soc@example.com" in smtp.lines("RCPT TO")[0][1]
    # Everything from the login onwards travelled encrypted.
    (encrypted, auth), = smtp.lines("AUTH")
    assert encrypted
    assert base64.b64decode(auth.split()[-1]).split(b"\0")[1:] == [SMTP_USER.encode(), SMTP_PASS.encode()]
    assert all(tls for tls, line in smtp.commands if line.upper().startswith(("MAIL", "RCPT", "DATA")))


async def test_the_password_is_not_sent_to_an_untrusted_server(smtp):
    """No test-only trust here: the real send() must refuse the self-signed certificate."""
    with capture_logs() as logs:
        await alerting._send_email("soc@example.com", scan(), [finding("Open admin panel")])
    assert [log["event"] for log in logs] == ["alert.email_failed"]
    assert smtp.lines("AUTH") == [] and smtp.messages == []


async def test_the_password_is_not_sent_without_encryption(certificate, monkeypatch):
    server = FakeSMTPServer(certificate.server, offer_starttls=False)
    await server.start()
    try:
        use_settings(monkeypatch, smtp_port=server.port)
        trust_the_test_certificate(monkeypatch, certificate)
        with capture_logs() as logs:
            await alerting._send_email("soc@example.com", scan(), [finding("Open admin panel")])
    finally:
        await server.stop()
    assert [log["event"] for log in logs] == ["alert.email_failed"]
    assert server.lines("AUTH") == [] and server.messages == []


async def test_an_unreachable_server_is_logged_and_does_not_raise(monkeypatch):
    use_settings(monkeypatch, smtp_port=1)          # nothing listens on port 1
    with capture_logs() as logs:
        await alerting._send_email("soc@example.com", scan(), [finding("Open admin panel")])
    assert [log["event"] for log in logs] == ["alert.email_failed"]
