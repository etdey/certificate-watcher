"""
Tests for the certificate checking module.

Copyright (c) 2026 Eric Dey. All rights reserved.
"""

import datetime
import socket
import unittest
from argparse import Namespace
from unittest.mock import patch

import certificate_watcher.certificate as cw_certificate
import certificate_watcher.config as cw_config
import certificate_watcher.starttls as cw_starttls
from certificate_watcher.checker import check_endpoints


class CheckEndpointsTests(unittest.TestCase):
	@staticmethod
	def _certificate(host, days_until_expiration, time_since_valid=None):
		today = datetime.datetime(2026, 1, 31, tzinfo=datetime.timezone.utc)
		return cw_certificate.CertificateSummary(
			host = host,
			port = 443,
			subject = f"CN={host}",
			issuer = "CN=Example CA",
			not_before = today,
			not_after = today + datetime.timedelta(days=days_until_expiration),
			time_since_valid = time_since_valid or datetime.timedelta(days=1),
			time_until_expiration = datetime.timedelta(days=days_until_expiration),
			san = [host],
		)

	def test_assigns_watch_metadata_and_classifies_expiration(self):
		watches = [
			cw_config.WatchTarget(
				id = "healthy",
				host = "healthy.example.test",
				port = 443,
				description = "Healthy endpoint",
				strict = True,
			),
			cw_config.WatchTarget(
				id = "warning",
				host = "warning.example.test",
				port = 465,
				description = "Warning endpoint",
				starttls = "smtp",
			),
			cw_config.WatchTarget(
				id = "critical",
				host = "critical.example.test",
				port = 993,
				description = "Critical endpoint",
				starttls = "imap",
			),
			cw_config.WatchTarget(
				id = "not-yet-valid",
				host = "future.example.test",
				port = 443,
				description = "Future endpoint",
			),
		]
		certificates = [
			self._certificate(watches[0].host, 21),
			self._certificate(watches[1].host, 20),
			self._certificate(watches[2].host, 5),
			self._certificate(
				watches[3].host,
				60,
				time_since_valid=datetime.timedelta(seconds=-1),
			),
		]
		config = cw_config.AppConfig(
			watch=watches,
			settings=cw_config.GeneralSettings(warning_days=20, critical_days=5),
		)

		with patch(
			"certificate_watcher.checker.cw_certificate.get_certificate",
			side_effect=certificates,
		):
			good, warning, critical, failures = check_endpoints(Namespace(), config)

		self.assertEqual(good, [certificates[0]])
		self.assertEqual(warning, [certificates[1]])
		self.assertEqual(critical, [certificates[2], certificates[3]])
		self.assertEqual(failures, [])
		self.assertIs(critical[1], certificates[3])
		self.assertEqual(
			[
				(certificate.cw_id, certificate.cw_description, certificate.cw_starttls)
				for certificate in certificates
			],
			[
				("healthy", "Healthy endpoint", ""),
				("warning", "Warning endpoint", "smtp"),
				("critical", "Critical endpoint", "imap"),
				("not-yet-valid", "Future endpoint", ""),
			],
		)

	def test_empty_watch_list_returns_empty_groups_without_fetching(self):
		with patch("certificate_watcher.checker.cw_certificate.get_certificate") as get_certificate:
			result = check_endpoints(Namespace(), cw_config.AppConfig())

		self.assertEqual(result, ([], [], [], []))
		get_certificate.assert_not_called()

	def test_lookup_failure_is_reported_and_later_watches_are_checked(self):
		failed = cw_config.WatchTarget(id="failed", host="missing.example.test", port=443, description="Missing")
		healthy = cw_config.WatchTarget(id="healthy", host="healthy.example.test", port=443)
		certificate = self._certificate(healthy.host, 50)
		config = cw_config.AppConfig(watch=[failed, healthy])

		with patch(
			"certificate_watcher.checker.cw_certificate.get_certificate",
			side_effect=[socket.gaierror(socket.EAI_NONAME, "name or service not known"), certificate],
		) as get_certificate:
			good, warning, critical, failures = check_endpoints(Namespace(), config)

		self.assertEqual(good, [certificate])
		self.assertEqual(warning, [])
		self.assertEqual(critical, [])
		self.assertEqual(len(failures), 1)
		self.assertEqual(
			(failures[0].host, failures[0].port, failures[0].error_type, failures[0].message),
			(failed.host, failed.port, "host lookup", "name or service not known"),
		)
		self.assertEqual(get_certificate.call_count, 2)

	def test_socket_connection_failures_are_classified_and_later_watches_continue(self):
		failures = [
			("timeout", TimeoutError("timed out"), "connection timeout"),
			("refused", ConnectionRefusedError("refused"), "connection refused"),
			("routing", OSError("network unreachable"), "connection error"),
		]
		healthy = cw_config.WatchTarget(id="healthy", host="healthy.example.test", port=443)
		certificate = self._certificate(healthy.host, 50)

		for failed_id, error, expected_type in failures:
			with self.subTest(failed_id=failed_id):
				failed = cw_config.WatchTarget(id=failed_id, host=f"{failed_id}.example.test", port=443)
				config = cw_config.AppConfig(
					watch=[failed, healthy],
					settings=cw_config.GeneralSettings(connection_timeout=12),
				)
				with patch(
					"certificate_watcher.checker.cw_certificate.get_certificate",
					side_effect=[cw_certificate.SocketConnectionError(error), certificate],
				):
					good, warning, critical, endpoint_failures = check_endpoints(Namespace(), config)

				self.assertEqual(good, [certificate])
				self.assertEqual(warning, [])
				self.assertEqual(critical, [])
				self.assertEqual(len(endpoint_failures), 1)
				self.assertEqual(endpoint_failures[0].error_type, expected_type)
				self.assertEqual(endpoint_failures[0].message, str(error))

	def test_starttls_failure_is_reported_and_later_watches_continue(self):
		failed = cw_config.WatchTarget(id="failed", host="smtp.example.test", port=587, starttls="smtp")
		healthy = cw_config.WatchTarget(id="healthy", host="healthy.example.test", port=443)
		certificate = self._certificate(healthy.host, 50)
		config = cw_config.AppConfig(watch=[failed, healthy])
		error = cw_starttls.StartTLSError("smtp", ConnectionError("greeting failed"))

		with patch(
			"certificate_watcher.checker.cw_certificate.get_certificate",
			side_effect=[error, certificate],
		):
			good, warning, critical, endpoint_failures = check_endpoints(Namespace(), config)

		self.assertEqual(good, [certificate])
		self.assertEqual(warning, [])
		self.assertEqual(critical, [])
		self.assertEqual(endpoint_failures[0].error_type, "STARTTLS negotiation")
		self.assertIn("smtp", endpoint_failures[0].message)

	def test_verification_failure_is_always_critical(self):
		certificate = self._certificate("verified.example.test", 50)
		certificate.verification_error = "certificate has expired"
		certificate.verify_code = 10
		config = cw_config.AppConfig(
			watch=[cw_config.WatchTarget(id="verified", host=certificate.host, port=443)],
		)

		with patch(
			"certificate_watcher.checker.cw_certificate.get_certificate",
			return_value=certificate,
		):
			good, warning, critical, endpoint_failures = check_endpoints(Namespace(), config)

		self.assertEqual(good, [])
		self.assertEqual(warning, [])
		self.assertEqual(critical, [certificate])
		self.assertEqual(endpoint_failures, [])


if __name__ == "__main__":
	unittest.main()
