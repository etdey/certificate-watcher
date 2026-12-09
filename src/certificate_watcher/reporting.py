"""
Reporting implementation for the certificate watcher.

Copyright (c) 2026 Eric Dey. All rights reserved.
"""

import smtplib
import ssl
from argparse import Namespace
from email.message import EmailMessage
from email.utils import formataddr, formatdate

import certificate_watcher.certificate as cw_certificate
from certificate_watcher.config import AppConfig


def plural(count, word, suffix='s'):
    """Pluralize word based on count with optional alternate suffix."""
    return word if abs(count) == 1 else word + suffix


def _send_email_report(options: Namespace, cw_config: AppConfig, output_groups) -> None:

    # select email subject marker by the first non-empty group
    ordered_groups = (
        ("failures", "🟥"),
        ("critical", "🟥"),
        ("warning", "🟨"),
        ("good", "🟩"),
    )
    subject_marker = next(
        (marker for group, marker in ordered_groups if output_groups.get(group)),
        None,
    )
    if subject_marker is None:
        return

    blocks = []
    for group, marker in ordered_groups:
        for cert in output_groups.get(group, []):
            if group == "failures":
                starttls = f" (starttls: {cert.cw_starttls})" if cert.cw_starttls else ""
                blocks.append(
                    "\n".join(
                        (
                            f"{marker} Endpoint {cert.host}:{cert.port}{starttls}",
                            f"\tDescription: {cert.cw_description}",
                            f"\tError: {cert.error_type}; {cert.message}",
                        )
                    )
                )
                continue

            starttls = f" (starttls: {cert.cw_starttls})" if cert.cw_starttls else ""
            unvalidated = " (unvalidated)" if not cert.validated else ""

            started_text = "None"
            if cert.time_since_valid is not None:
                days_ago = f"{plural(cert.time_since_valid.days, 'day')} ago"
                started_text = f"{cert.not_before}, ({cert.time_since_valid.days} {days_ago})"

            expires_text = "None"
            if cert.time_until_expiration is not None:
                days_left = f"{plural(cert.time_until_expiration.days, 'day')} left"
                expires_text = f"{cert.not_after}, ({cert.time_until_expiration.days} {days_left})"

            verification_text = ""
            if cert.verification_error:
                verif_label = cw_certificate.verification_label(cert.verify_code)
                verification_text = f"{verif_label}; {cert.verification_error}"

            certificate_lines = [
                f"{marker} Certificate for {cert.host}:{cert.port}{starttls}",
                f"\tDescription: {cert.cw_description}",
                f"\tSubject: {cert.subject}{unvalidated}",
                f"\tIssuer: {cert.issuer}",
                f"\tStarted: {started_text}",
                f"\tExpires: {expires_text}",
            ]
            if verification_text:
                certificate_lines.append(f"\tVerification: {verification_text}")
            blocks.append(
                "\n".join(certificate_lines)
            )
    body = "\n\n".join(blocks)

    email_destinations = [
        destination
        for destination in cw_config.notifications.destinations
        if destination.type == "email"
    ]
    if not email_destinations:
        return

    mailhost = cw_config.notifications.mailhost
    if mailhost is None:
        raise ValueError("email notifications require notifications.source.email.mailhost.host")

    timeout = cw_config.settings.connection_timeout
    with smtplib.SMTP(mailhost.host, mailhost.port, timeout=timeout) as smtp:
        smtp.ehlo()
        starttls_succeeded = False
        try:
            smtp.starttls(context=ssl.create_default_context())
            smtp.ehlo()  # second EHLO required by RFC 3207 after STARTTLS
            starttls_succeeded = True
            # TODO: Add application info logging here for successful STARTTLS
        except smtplib.SMTPNotSupportedError:
            # STARTTLS is not supported by the server
            # TODO: Add application error logging here for failed STARTTLS
            pass

        # Authenticate with the server under these conditions:
        #   1.  user name is specified in the mailhost configuration, AND
        #   2.  either STARTTLS succeeded OR secure_auth is not required
        # This prevents cleartext credentials from being sent over an
        # unencrypted connection unless explicitly allowed by configuration.
        #
        if mailhost.user is not None and (starttls_succeeded or not mailhost.secure_auth):
            try:
                smtp.login(mailhost.user, mailhost.password or "")
                # TODO: Add application info logging here for successful authentication
            except (smtplib.SMTPException, OSError):
                # Auth failed, but give it a best-effort attempt w/o auth
                # TODO: Add application error logging here for failed authentication
                pass

        # Pipeline all individual email messages through open SMTP connection; if an
        # individual recipient address is refused, continue with the next one.
        #
        for destination in email_destinations:
            message = EmailMessage()
            message["From"] = formataddr((destination.from_name, destination.from_address))
            message["To"] = formataddr((destination.to_name, destination.to_address))
            message["Subject"] = f"SSL/TLS Certificate Watcher Report {subject_marker}"
            message["Date"] = formatdate(localtime=True)
            if len(output_groups.get("critical", [])) > 0:
                message["Importance"] = "high"
            message["Content-Type"] = "text/plain; charset=utf-8"
            message.set_content(body, charset="utf-8")
            try:
                smtp.send_message(message)
                # TODO: Add application logging here for successful send to recipient
            except smtplib.SMTPRecipientsRefused:
                # The session remains usable after the refusal, so continue with the next recipient.
                # Any other failure compromises the MTA conversation, the exception is uncaught and raised to caller.
                # TODO: Add application error logging for invalid recipient
                pass


def send_reports(options: Namespace, cw_config: AppConfig, good_certs, warn_certs, crit_certs, endpoint_failures) -> None:

    output_groups = {
        'good': [],
        'warning': [],
        'critical': [],
        'failures': endpoint_failures,
    }
    if 'good' in options.report:
        output_groups['good'] = good_certs
    if 'warning' in options.report:
        output_groups['warning'] = warn_certs
    if 'critical' in options.report:
        output_groups['critical'] = crit_certs

    reporting_types = set()
    for nd in cw_config.notifications.destinations:
        reporting_types.add(nd.type)

    if 'email' in reporting_types:
        _send_email_report(options, cw_config, output_groups)
