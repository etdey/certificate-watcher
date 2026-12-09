"""
Tests for certificate report delivery.

Copyright (c) 2026 Eric Dey. All rights reserved.
"""

import smtplib
import ssl
import unittest
from argparse import Namespace
from email.utils import parseaddr
from unittest.mock import Mock, patch

from certificate_watcher.certificate import EndpointFailure
from certificate_watcher.config import EmailNotification, MailhostConfig, NotificationsConfig, AppConfig
from certificate_watcher.reporting import _send_email_report, send_reports, plural

RECIPIENTS = ["ops1@example.test", "ops2@example.test", "ops3@example.test"]


class FakeSMTP:
	"""Stand-in for smtplib.SMTP that raises the configured errors and records the outcome."""

	def __init__(self, starttls_error=None, login_error=None, send_errors=None):
		self.starttls_error = starttls_error
		self.login_error = login_error
		self.send_errors = send_errors or {}
		self.logged_in = False
		self.delivered = []

	def __call__(self, host, port, timeout=None):
		return self

	def __enter__(self):
		return self

	def __exit__(self, *exc_info):
		return False

	def ehlo(self):
		pass

	def starttls(self, context=None):
		if self.starttls_error:
			raise self.starttls_error

	def login(self, user, password):
		if self.login_error:
			raise self.login_error
		self.logged_in = True

	def send_message(self, message):
		recipient = parseaddr(message["To"])[1]
		if recipient in self.send_errors:
			raise self.send_errors[recipient]
		self.delivered.append(recipient)


class CertVerifyFailure(ssl.SSLCertVerificationError):
	pass


class ReportingTests(unittest.TestCase):
	def _config(self):
		return AppConfig(
			notifications=NotificationsConfig(
				destinations=[
					EmailNotification(
						type="email",
						from_address="watcher@example.test",
						to_address="ops@example.test",
					)
				],
				mailhost=MailhostConfig(host="smtp.example.test"),
			)
		)

	def test_all_failures_are_sent_as_email_report(self):
		failure = EndpointFailure(
			host="missing.example.test",
			port=443,
			error_type="host lookup",
			message="name or service not known",
			cw_description="Missing endpoint",
		)
		smtp = Mock()
		smtp_context = Mock()
		smtp_context.__enter__ = Mock(return_value=smtp)
		smtp_context.__exit__ = Mock(return_value=False)

		with patch("certificate_watcher.reporting.smtplib.SMTP", return_value=smtp_context):
			_send_email_report(
				Namespace(report=["good"]),
				self._config(),
				{"good": [], "warning": [], "critical": [], "failures": [failure]},
			)

		message = smtp.send_message.call_args.args[0]
		body = message.get_content()
		self.assertIn(failure.host, body)
		self.assertIn(failure.error_type, body)
		self.assertIn(failure.message, body)

	def test_pluralization(self):
		self.assertEqual(plural(1, "day"), "day")   # singular
		self.assertEqual(plural(-1, "day"), "day")  # negative singular
		self.assertEqual(plural(3, "day"), "days")  # default suffix
		self.assertEqual(plural(0, "box", "es"), "boxes")  # alternate suffix


class MailhostDeliveryTests(unittest.TestCase):
	def _deliver(self, fake, mailhost=None):
		cw_config = AppConfig(
			notifications=NotificationsConfig(
				destinations=[
					EmailNotification(type="email", from_address="watcher@example.test", to_address=to_address)
					for to_address in RECIPIENTS
				],
				mailhost=mailhost or MailhostConfig(host="smtp.example.test"),
			)
		)
		failure = EndpointFailure(
			host="down.example.test",
			port=443,
			error_type="host lookup",
			message="name or service not known",
			cw_description="Down endpoint",
		)
		groups = {"good": [], "warning": [], "critical": [], "failures": [failure]}
		with patch("certificate_watcher.reporting.smtplib.SMTP", fake):
			_send_email_report(Namespace(report=["good"]), cw_config, groups)

	def test_refused_recipient_does_not_stop_later_recipients(self):
		refused = smtplib.SMTPRecipientsRefused({RECIPIENTS[0]: (550, b"5.1.1 User unknown")})
		fake = FakeSMTP(send_errors={RECIPIENTS[0]: refused})

		self._deliver(fake)

		self.assertEqual(fake.delivered, RECIPIENTS[1:])

	def test_fatal_send_error_stops_delivery(self):
		for error in (smtplib.SMTPServerDisconnected("connection lost"), OSError("network down")):
			with self.subTest(error=type(error).__name__):
				fake = FakeSMTP(send_errors={RECIPIENTS[1]: error})

				with self.assertRaises(type(error)):
					self._deliver(fake)

				self.assertEqual(fake.delivered, RECIPIENTS[:1])

	def test_starttls_validation_failure_never_downgrades(self):
		fake = FakeSMTP(starttls_error=CertVerifyFailure("certificate verify failed"))
		mailhost = MailhostConfig(host="smtp.example.test", user="watcher", password="secret", secure_auth=False)

		with self.assertRaises(ssl.SSLCertVerificationError):
			self._deliver(fake, mailhost)

		self.assertFalse(fake.logged_in)
		self.assertEqual(fake.delivered, [])

	def test_unsupported_starttls_with_secure_auth_skips_login(self):
		fake = FakeSMTP(starttls_error=smtplib.SMTPNotSupportedError("no STARTTLS"))
		mailhost = MailhostConfig(host="smtp.example.test", user="watcher", password="secret")

		self._deliver(fake, mailhost)

		self.assertFalse(fake.logged_in)
		self.assertEqual(fake.delivered, RECIPIENTS)

	def test_authentication_failure_still_delivers_without_login(self):
		fake = FakeSMTP(login_error=smtplib.SMTPAuthenticationError(535, b"bad credentials"))
		mailhost = MailhostConfig(host="smtp.example.test", user="watcher", password="secret")

		self._deliver(fake, mailhost)

		self.assertFalse(fake.logged_in)
		self.assertEqual(fake.delivered, RECIPIENTS)


if __name__ == "__main__":
	unittest.main()
