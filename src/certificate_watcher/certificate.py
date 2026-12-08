"""
Module to validate SSL/TLS certificates details from an SSL/TLS socket.

Copyright (c) 2026 Eric Dey. All rights reserved.
"""

import datetime
import socket
import ssl
from dataclasses import dataclass

import cryptography.x509

import certificate_watcher.starttls as cw_starttls


# Socket connection timeout parameters; units are seconds.
# These are stricly for socket connection, not host name resolution or TLS handshake
CONNECTION_TIMEOUT_DEFAULT = 30
CONNECTION_TIMEOUT_MIN = 1
CONNECTION_TIMEOUT_MAX = 300


@dataclass
class CertificateSummary:
    host: str
    port: int
    subject: str
    issuer: str
    not_before: datetime.datetime | None
    not_after: datetime.datetime | None
    time_since_valid: datetime.timedelta | None
    time_until_expiration: datetime.timedelta | None
    san: list[str]
    validated: bool = False
    verification_error: str = ""
    verify_code: int | None = None
    cw_id: str = ""
    cw_description: str = ""
    cw_starttls: str = ""


@dataclass
class EndpointFailure:
    host: str
    port: int
    error_type: str
    message: str
    cw_id: str = ""
    cw_description: str = ""
    cw_starttls: str = ""


class SocketConnectionError(OSError):
    """A failure raised while establishing the endpoint TCP connection."""

    def __init__(self, exception: OSError):
        self.exception = exception
        super().__init__(str(exception))


class NoCertificateError(OSError):
    """A successful TLS connection that presented no peer certificate."""


def verification_label(verify_code: int | None) -> str:
    """Returns the short status label for an OpenSSL verification code."""
    if verify_code == 10:
        return "expired"
    if verify_code == 9:
        return "not yet valid"
    if verify_code in (18, 19, 20, 21):
        return "untrusted chain"
    if verify_code == 62:
        return "hostname mismatch"
    if verify_code is None:
        return "no certificate"
    return "other"


def create_ssl_context(strict: bool = True) -> ssl.SSLContext:
    """Creates an SSL context for connecting to a TLS server.

    Args:
        strict (bool): Whether to validate the peer's CA chain, signature,
            and hostname. When False, an unverified context is returned so
            only the certificate summary can be retrieved. Defaults to True.

    Returns:
        ssl.SSLContext: The configured SSL context.
    """
    if strict:
        return ssl.create_default_context()
    return ssl._create_unverified_context()


def _connect_tls(
    host: str,
    port: int,
    starttls: str | None = None,
    strict: bool = True,
    timeout: int = CONNECTION_TIMEOUT_DEFAULT,
) -> ssl.SSLSocket:
    """Opens a TLS connection to the given host and port, optionally via STARTTLS.

    Args:
        host (str): The remote host name or IP address to connect to.
        port (int): The remote port number to connect to.
        starttls (str | None): The STARTTLS protocol to use (e.g. "smtp", "imap"),
            or None for a direct TLS connection. Defaults to None.
        strict (bool): Whether to validate the CA chain, signature, and
            hostname of the peer certificate. When False, the connection
            succeeds regardless of trust or hostname mismatches, and only
            the certificate summary information is available. Defaults to True.
        timeout (int): Socket connection timeout in seconds.

    Returns:
        ssl.SSLSocket: The established SSL socket.
    """
    context = create_ssl_context(strict)
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError as e:
        raise SocketConnectionError(e) from e
    try:
        if starttls is not None:
            return cw_starttls.starttls(sock, starttls, context, remote_host=host)
        return context.wrap_socket(sock, server_hostname=host)
    except BaseException:
        sock.close()
        raise


def _read_certificate(
    host: str,
    port: int,
    starttls: str | None,
    strict: bool,
    timeout: int,
    today: datetime.datetime,
) -> CertificateSummary:
    with _connect_tls(host, port, starttls, strict, timeout) as ssl_socket:
        der_cert = ssl_socket.getpeercert(binary_form=True)
        if not der_cert:
            raise NoCertificateError("No certificate presented.")

        cert = cryptography.x509.load_der_x509_certificate(der_cert)

        subject = cert.subject.rfc4514_string()
        issuer = cert.issuer.rfc4514_string()
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc

        san = []
        try:
            san_extension = cert.extensions.get_extension_for_class(cryptography.x509.SubjectAlternativeName)
            san = [str(san) for san in san_extension.value]
        except cryptography.x509.ExtensionNotFound:
            san = []

        return CertificateSummary(
            host=host,
            port=port,
            subject=subject,
            issuer=issuer,
            not_before=not_before,
            not_after=not_after,
            time_since_valid=today - not_before,
            time_until_expiration=not_after - today,
            san=san,
            validated=strict,
        )


def _placeholder_certificate(host: str, port: int) -> CertificateSummary:
    return CertificateSummary(
        host=host,
        port=port,
        subject="",
        issuer="",
        not_before=None,
        not_after=None,
        time_since_valid=None,
        time_until_expiration=None,
        san=[],
        validated=False,
    )


def get_certificate(
    host: str,
    port: int,
    starttls: str | None = None,
    strict: bool = True,
    timeout: int = CONNECTION_TIMEOUT_DEFAULT,
    today: datetime.datetime | None = None,
) -> CertificateSummary:
    """Connects to a host/port and extracts a summary of its SSL/TLS certificate.

    Args:
        host (str): The remote host name or IP address to connect to.
        port (int): The remote port number to connect to.
        starttls (str | None): The STARTTLS protocol to use (e.g. "smtp", "imap"),
            or None for a direct TLS connection. Defaults to None.
        strict (bool): Whether to validate the CA chain, signature, and hostname
            of the peer certificate. Defaults to True.
        timeout (int): Socket connection timeout in seconds.
        today (datetime.datetime | None): The current date and time to use for
            comparisons. Defaults to None, which means the current system time
            will be used.

    Returns:
        CertificateSummary: A summary of the certificate details.
    """
    if not isinstance(today, datetime.datetime):
        today = datetime.datetime.now(datetime.timezone.utc)

    try:
        return _read_certificate(host, port, starttls, strict, timeout, today)
    except NoCertificateError as e:
        cert = _placeholder_certificate(host, port)
        cert.verification_error = str(e)
        return cert
    except ssl.SSLCertVerificationError as verify_exc:
        try:
            # try parsing certificate details without strict verification
            cert = _read_certificate(host, port, starttls, False, timeout, today)
        except OSError:
            cert = _placeholder_certificate(host, port)

        # regardless of non-strict success, record original exception details
        cert.verification_error = verify_exc.verify_message
        cert.verify_code = verify_exc.verify_code
        cert.validated = False
        return cert
