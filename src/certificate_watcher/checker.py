"""
Checking logic for certificate valid times

Copyright (c) 2026 Eric Dey. All rights reserved.
"""

import socket
import ssl
from argparse import Namespace

import certificate_watcher.certificate as cw_certificate
import certificate_watcher.config as cw_config
import certificate_watcher.starttls as cw_starttls


# tuple of good, warning, critical certificates, and endpoint failures
CertificateCheckResult = tuple[
    list[cw_certificate.CertificateSummary],
    list[cw_certificate.CertificateSummary],
    list[cw_certificate.CertificateSummary],
    list[cw_certificate.EndpointFailure],
]


def check_endpoints(options: Namespace, cert_config: cw_config.AppConfig) -> CertificateCheckResult:
    good_certs = []
    warn_certs = []
    crit_certs = []
    endpoint_failures = []

    for watch in cert_config.watch:
        try:
            cert = cw_certificate.get_certificate(
                watch.host,
                watch.port,
                starttls=watch.starttls,
                strict=watch.strict,
                timeout=cert_config.settings.connection_timeout,
            )
        except (cw_certificate.SocketConnectionError, socket.gaierror) as e:
            orig_exc = e.exception if isinstance(e, cw_certificate.SocketConnectionError) else e
            if isinstance(orig_exc, socket.gaierror):
                error_type = "host lookup"
            elif isinstance(orig_exc, TimeoutError):
                error_type = "connection timeout"
            elif isinstance(orig_exc, ConnectionRefusedError):
                error_type = "connection refused"
            else:
                error_type = "connection error"
            endpoint_failures.append(
                cw_certificate.EndpointFailure(
                    host=watch.host,
                    port=watch.port,
                    error_type=error_type,
                    message=orig_exc.strerror or str(orig_exc),
                    cw_id=watch.id,
                    cw_description=watch.description,
                    cw_starttls=watch.starttls or "",
                )
            )
            continue
        except cw_starttls.StartTLSError as e:
            endpoint_failures.append(
                cw_certificate.EndpointFailure(
                    host=watch.host,
                    port=watch.port,
                    error_type="STARTTLS negotiation",
                    message=f"{e.protocol}: {e.exception}",
                    cw_id=watch.id,
                    cw_description=watch.description,
                    cw_starttls=watch.starttls or "",
                )
            )
            continue
        except (ssl.SSLError, TimeoutError, ConnectionError) as e:
            endpoint_failures.append(
                cw_certificate.EndpointFailure(
                    host=watch.host,
                    port=watch.port,
                    error_type="TLS handshake",
                    message=str(e),
                    cw_id=watch.id,
                    cw_description=watch.description,
                    cw_starttls=watch.starttls or "",
                )
            )
            continue

        cert.cw_id = watch.id
        cert.cw_description = watch.description
        cert.cw_starttls = watch.starttls or ""

        if cert.verification_error \
                or cert.time_since_valid is None \
                or cert.time_until_expiration is None:
            crit_certs.append(cert)
        elif cert.time_since_valid.total_seconds() < 0:  # not yet valid
            crit_certs.append(cert)
        elif cert.time_until_expiration.days <= cert_config.settings.critical_days:
            crit_certs.append(cert)
        elif cert.time_until_expiration.days <= cert_config.settings.warning_days:
            warn_certs.append(cert)
        else:  # valid with sufficient time before expiration
            good_certs.append(cert)


    return good_certs, warn_certs, crit_certs, endpoint_failures
