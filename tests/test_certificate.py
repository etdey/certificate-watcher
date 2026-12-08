"""
Tests for the certificate module of the certificate watcher.

Copyright (c) 2026 Eric Dey. All rights reserved.
"""


import datetime
import unittest
from unittest.mock import Mock, patch

import certificate_watcher.certificate as cw_certificate
from certificate_watcher.reporting import plural


class _FakeName:
	def __init__(self, rendered):
		self.rendered = rendered

	def rfc4514_string(self):
		return self.rendered


class _FakeAlternativeName:
	def __init__(self, rendered):
		self.rendered = rendered

	def __str__(self):
		return self.rendered


class CreateSslContextTests(unittest.TestCase):
	def test_strict_mode_uses_default_context(self):
		expected_context = object()
		with (
			patch.object(cw_certificate.ssl, "create_default_context", return_value=expected_context) as default_context,
			patch.object(cw_certificate.ssl, "_create_unverified_context") as unverified_context,
		):
			result = cw_certificate.create_ssl_context(strict=True)

		self.assertIs(result, expected_context)
		default_context.assert_called_once_with()
		unverified_context.assert_not_called()

	def test_non_strict_mode_uses_unverified_context(self):
		expected_context = object()
		with (
			patch.object(cw_certificate.ssl, "create_default_context") as default_context,
			patch.object(cw_certificate.ssl, "_create_unverified_context", return_value=expected_context) as unverified_context,
		):
			result = cw_certificate.create_ssl_context(strict=False)

		self.assertIs(result, expected_context)
		default_context.assert_not_called()
		unverified_context.assert_called_once_with()


class ConnectTlsTests(unittest.TestCase):
	def test_direct_tls_connects_and_wraps_with_hostname(self):
		host = "mail.example.test"
		port = 465
		raw_socket = object()
		wrapped_socket = object()
		context = Mock()
		context.wrap_socket.return_value = wrapped_socket

		with (
			patch("certificate_watcher.certificate.create_ssl_context", return_value=context) as create_context,
			patch("certificate_watcher.certificate.socket.create_connection", return_value=raw_socket) as connect,
		):
			result = cw_certificate._connect_tls(host, port, strict=False)

		self.assertIs(result, wrapped_socket)
		create_context.assert_called_once_with(False)
		connect.assert_called_once_with((host, port), timeout=cw_certificate.CONNECTION_TIMEOUT_DEFAULT)
		context.wrap_socket.assert_called_once_with(raw_socket, server_hostname=host)

	def test_connection_timeout_is_used_for_socket_setup(self):
		raw_socket = object()
		wrapped_socket = object()
		context = Mock()
		context.wrap_socket.return_value = wrapped_socket
		observed = {}

		def connect(address, timeout):
			observed["address"] = address
			observed["timeout"] = timeout
			return raw_socket

		with (
			patch("certificate_watcher.certificate.create_ssl_context", return_value=context),
			patch("certificate_watcher.certificate.socket.create_connection", side_effect=connect),
		):
			result = cw_certificate._connect_tls("mail.example.test", 465, strict=False, timeout=17)

		self.assertIs(result, wrapped_socket)
		self.assertEqual(observed, {"address": ("mail.example.test", 465), "timeout": 17})

	def test_tcp_connection_error_is_wrapped_before_tls(self):
		error = ConnectionResetError("network reset")
		with patch(
			"certificate_watcher.certificate.socket.create_connection",
			side_effect=error,
		):
			with self.assertRaises(cw_certificate.SocketConnectionError) as raised:
				cw_certificate._connect_tls("mail.example.test", 465)

		self.assertIs(raised.exception.exception, error)

	def test_starttls_delegates_without_direct_socket_wrapping(self):
		host = "mail.example.test"
		port = 587
		raw_socket = object()
		wrapped_socket = object()
		context = Mock()

		with (
			patch("certificate_watcher.certificate.create_ssl_context", return_value=context) as create_context,
			patch("certificate_watcher.certificate.socket.create_connection", return_value=raw_socket) as connect,
			patch("certificate_watcher.certificate.cw_starttls.starttls", return_value=wrapped_socket) as starttls,
		):
			result = cw_certificate._connect_tls(host, port, starttls="smtp", strict=True)

		self.assertIs(result, wrapped_socket)
		create_context.assert_called_once_with(True)
		connect.assert_called_once_with((host, port), timeout=cw_certificate.CONNECTION_TIMEOUT_DEFAULT)
		starttls.assert_called_once_with(raw_socket, "smtp", context, remote_host=host)
		context.wrap_socket.assert_not_called()


class GetCertificateTests(unittest.TestCase):
	def setUp(self):
		self.host = "www.example.test"
		self.port = 443
		self.today = datetime.datetime(2026, 9, 27, tzinfo=datetime.timezone.utc)
		self.not_before = datetime.datetime(2026, 9, 1, tzinfo=datetime.timezone.utc)
		self.not_after = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)

	def _tls_connection(self, der_certificate):
		ssl_socket = Mock()
		ssl_socket.getpeercert.return_value = der_certificate
		connection = Mock()
		connection.__enter__ = Mock(return_value=ssl_socket)
		connection.__exit__ = Mock(return_value=False)
		return connection, ssl_socket

	def _parsed_certificate(self, extensions):
		return Mock(
			subject=_FakeName("CN=www.example.test"),
			issuer=_FakeName("CN=Example CA"),
			not_valid_before_utc=self.not_before,
			not_valid_after_utc=self.not_after,
			extensions=extensions,
		)

	def test_maps_certificate_fields_sans_and_validity_deltas(self):
		der_certificate = b"mock DER certificate"
		connection, ssl_socket = self._tls_connection(der_certificate)
		sans = [
			_FakeAlternativeName("<DNSName(value='www.example.test')>"),
			_FakeAlternativeName("<DNSName(value='api.example.test')>"),
		]
		extensions = Mock()
		extensions.get_extension_for_class.return_value.value = sans
		parsed_certificate = self._parsed_certificate(extensions)

		with (
			patch("certificate_watcher.certificate._connect_tls", return_value=connection),
			patch(
				"certificate_watcher.certificate.cryptography.x509.load_der_x509_certificate",
				return_value=parsed_certificate,
			) as load_certificate,
		):
			result = cw_certificate.get_certificate(
				self.host,
				self.port,
				starttls="smtp",
				strict=False,
				today=self.today,
			)

		self.assertEqual(
			result,
			cw_certificate.CertificateSummary(
				host=self.host,
				port=self.port,
				subject="CN=www.example.test",
				issuer="CN=Example CA",
				not_before=self.not_before,
				not_after=self.not_after,
				time_since_valid=datetime.timedelta(days=26),
				time_until_expiration=datetime.timedelta(days=65),
				san=[str(san) for san in sans],
			),
		)
		self.assertEqual((result.cw_id, result.cw_description, result.cw_starttls), ("", "", ""))

	def test_missing_san_extension_results_in_empty_san_list(self):
		connection, _ = self._tls_connection(b"mock DER certificate")
		extensions = Mock()
		extensions.get_extension_for_class.side_effect = cw_certificate.cryptography.x509.ExtensionNotFound(
			"SAN extension not found",
			cw_certificate.cryptography.x509.ObjectIdentifier("2.5.29.17"),
		)
		parsed_certificate = self._parsed_certificate(extensions)

		with (
			patch("certificate_watcher.certificate._connect_tls", return_value=connection),
			patch(
				"certificate_watcher.certificate.cryptography.x509.load_der_x509_certificate",
				return_value=parsed_certificate,
			),
		):
			result = cw_certificate.get_certificate(self.host, self.port, today=self.today)

		self.assertEqual(result.san, [])

	def test_empty_der_certificate_returns_placeholder(self):
		connection, ssl_socket = self._tls_connection(b"")
		with (
			patch("certificate_watcher.certificate._connect_tls", return_value=connection),
			patch("certificate_watcher.certificate.cryptography.x509.load_der_x509_certificate") as load_certificate,
		):
			result = cw_certificate.get_certificate(self.host, self.port, today=self.today)

		ssl_socket.getpeercert.assert_called_once_with(binary_form=True)
		load_certificate.assert_not_called()
		self.assertTrue(result.verification_error)
		self.assertIsNone(result.not_before)
		self.assertIsNone(result.time_until_expiration)

	def test_verification_failure_retries_unverified_and_retains_failure(self):
		class VerificationFailure(cw_certificate.ssl.SSLCertVerificationError):
			@property
			def verify_code(self):
				return 10

			@property
			def verify_message(self):
				return "certificate has expired"

		retry_connection, _ = self._tls_connection(b"mock DER certificate")
		extensions = Mock()
		extensions.get_extension_for_class.side_effect = cw_certificate.cryptography.x509.ExtensionNotFound(
			"SAN extension not found",
			cw_certificate.cryptography.x509.ObjectIdentifier("2.5.29.17"),
		)
		parsed_certificate = self._parsed_certificate(extensions)

		with (
			patch("certificate_watcher.certificate._connect_tls", side_effect=[VerificationFailure(), retry_connection]),
			patch(
				"certificate_watcher.certificate.cryptography.x509.load_der_x509_certificate",
				return_value=parsed_certificate,
			),
		):
			result = cw_certificate.get_certificate(self.host, self.port, today=self.today)

		self.assertFalse(result.validated)
		self.assertEqual(result.verify_code, 10)
		self.assertEqual(result.verification_error, "certificate has expired")
		self.assertEqual(result.time_until_expiration, datetime.timedelta(days=65))

	def test_verification_retry_failure_returns_placeholder(self):
		class VerificationFailure(cw_certificate.ssl.SSLCertVerificationError):
			verify_code = 9
			verify_message = "certificate is not yet valid"

		with patch(
			"certificate_watcher.certificate._connect_tls",
			side_effect=[VerificationFailure(), cw_certificate.SocketConnectionError(TimeoutError("timed out"))],
		):
			result = cw_certificate.get_certificate(self.host, self.port, today=self.today)

		self.assertFalse(result.validated)
		self.assertEqual(result.verify_code, 9)
		self.assertEqual(result.verification_error, "certificate is not yet valid")
		self.assertIsNone(result.not_before)
		self.assertIsNone(result.time_until_expiration)

	def test_unrelated_tls_failure_does_not_retry(self):
		error = cw_certificate.ssl.SSLError("handshake failed")
		with patch("certificate_watcher.certificate._connect_tls", side_effect=error) as connect:
			with self.assertRaises(cw_certificate.ssl.SSLError):
				cw_certificate.get_certificate(self.host, self.port, today=self.today)

		connect.assert_called_once()


if __name__ == "__main__":
	unittest.main()
