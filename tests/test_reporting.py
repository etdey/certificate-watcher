"""
Tests for certificate report delivery.

Copyright (c) 2026 Eric Dey. All rights reserved.
"""

import unittest
from argparse import Namespace
from unittest.mock import Mock, patch

from certificate_watcher.certificate import EndpointFailure
from certificate_watcher.config import EmailNotification, MailhostConfig, NotificationsConfig, AppConfig
from certificate_watcher.reporting import _send_email_report, send_reports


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


if __name__ == "__main__":
	unittest.main()
