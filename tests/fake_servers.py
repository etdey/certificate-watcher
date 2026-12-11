"""
Minimal loopback SMTP and IMAP servers that offer STARTTLS.

They exist so tests can run the real smtplib and imaplib against a live
socket, which detects breakage of the library internals that
certificate_watcher.starttls depends on. Connections are served one at a time
until the server is closed; strict verification failures cause a reconnect.

Copyright (c) 2026 Eric Dey. All rights reserved.
"""

import datetime
import socket
import ssl
import tempfile
import threading
from pathlib import Path

import cryptography.x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


CERT_COMMON_NAME = "fake-tls-server.test.example.com"


def _read_line(sock: socket.socket) -> bytes:
    """reads one CRLF-terminated line; returns b"" when the peer closes"""
    line = b""
    while not line.endswith(b"\n"):
        data = sock.recv(1)
        if not data:
            return b""
        line += data
    return line


class FakeStartTLSServer:
    """
    Base class for a sequential TCP server that upgrades to TLS on request.
    This is subclassed by the fake SMTP and IMAP protocol servers.
    """

    def __init__(self) -> None:
        self.error: BaseException | None = None
        self._tls: ssl.SSLSocket | None = None
        self._stopping = threading.Event()
        self._listener = socket.create_server(("127.0.0.1", 0))
        self._listener.settimeout(0.1)  # lets _serve notice _stopping
        self.host, self.port = self._listener.getsockname()
        self._tmpdir = tempfile.TemporaryDirectory()
        self._context = self._build_server_context(Path(self._tmpdir.name))
        self._thread = threading.Thread(target=self._serve, daemon=True)

    @staticmethod
    def _build_server_context(directory: Path) -> ssl.SSLContext:
        key = ec.generate_private_key(ec.SECP256R1())
        name = cryptography.x509.Name([cryptography.x509.NameAttribute(NameOID.COMMON_NAME, CERT_COMMON_NAME)])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            cryptography.x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(cryptography.x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .sign(key, hashes.SHA256())
        )
        cert_path = directory / "cert.pem"
        key_path = directory / "key.pem"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_path, key_path)
        return context

    def _serve(self) -> None:
        while not self._stopping.is_set():
            try:
                conn, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:  # listener closed
                return
            self._tls = None
            try:
                with conn:
                    conn.settimeout(10)
                    self.converse(conn)
            except BaseException as e:  # surfaced to the test via .error
                self.error = e
            finally:
                if self._tls is not None:  # wrap_socket moved the descriptor out of conn
                    self._tls.close()

    def converse(self, conn: socket.socket) -> None:
        """handle conversation with client until ending command or connection closed"""
        raise NotImplementedError

    def upgrade_tls(self, conn: socket.socket) -> ssl.SSLSocket:
        """upgrade socket to TLS encryption"""
        self._tls = self._context.wrap_socket(conn, server_side=True)
        return self._tls

    def __enter__(self) -> "FakeStartTLSServer":
        self._thread.start()
        return self

    def __exit__(self, *exc_info) -> None:
        self._stopping.set()
        self._thread.join(timeout=10)
        self._listener.close()
        self._tmpdir.cleanup()


class FakeSmtpServer(FakeStartTLSServer):
    """
    Fake SMTP server for testing STARTTLS. It implements just enough of the
    server side of the protocol to exercise the code in starttls.py that
    has custom hooks into the STARTTLS flow of Python's smtplib client.
    """

    def converse(self, conn: socket.socket) -> None:
        conn.sendall(b"220 fake ESMTP ready\r\n")
        tls: socket.socket | None = None  # TLS socket after upgrade
        while True:
            s = tls or conn  # current socket is TLS socket, else original
            line = _read_line(s)
            command = line.split(b" ")[0].strip().upper()
            if command == b"EHLO":
                offered = b"250 OK\r\n" if tls else b"250-fake\r\n250 STARTTLS\r\n"
                s.sendall(offered)
            elif command == b"STARTTLS":
                """upgrade socket to TLS encryption"""
                conn.sendall(b"220 Ready to start TLS\r\n")
                tls = self.upgrade_tls(s)
            elif command == b"QUIT":
                s.sendall(b"221 Bye\r\n")
                return
            elif not line:  # client closed
                return
            else:
                s.sendall(b"250 OK\r\n")  # just say OK to all other commands


class FakeImapServer(FakeStartTLSServer):
    """
    Fake IMAP4 server for testing STARTTLS. It implements just enough of the
    server side of the protocol to exercise the code in starttls.py that
    has custom hooks into the STARTTLS flow of Python's imaplib.IMAP4 client.
    """

    def converse(self, conn: socket.socket) -> None:
        conn.sendall(b"* OK [CAPABILITY IMAP4rev1 STARTTLS] fake IMAP ready\r\n")
        tls: socket.socket | None = None  # TLS socket after upgrade
        while True:
            s = tls or conn  # current socket is TLS socket, else original
            line = _read_line(s)
            if not line:  # client closed
                return
            tag, _, rest = line.strip().partition(b" ")
            command = rest.split(b" ")[0].upper()
            if command == b"CAPABILITY":
                capabilities = b"IMAP4rev1" if tls else b"IMAP4rev1 STARTTLS"
                s.sendall(b"* CAPABILITY " + capabilities + b"\r\n" + tag + b" OK done\r\n")
            elif command == b"STARTTLS":
                """upgrade socket to TLS encryption"""
                s.sendall(tag + b" OK Begin TLS negotiation\r\n")
                tls = self.upgrade_tls(s)
            elif command == b"LOGOUT":
                s.sendall(b"* BYE bye\r\n" + tag + b" OK logout\r\n")
                return
            else:
                s.sendall(tag + b" OK done\r\n")  # just say OK to all other commands
