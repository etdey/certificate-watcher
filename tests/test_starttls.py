"""
Tests for STARTTLS protocol handling.

Copyright (c) 2026 Eric Dey. All rights reserved.
"""


import imaplib
import smtplib
import socket
import ssl
import unittest
from unittest.mock import Mock, patch

import cryptography.x509

import certificate_watcher.certificate as cw_certificate
import certificate_watcher.starttls as cw_starttls
from tests.fake_servers import CERT_COMMON_NAME, FakeImapServer, FakeSmtpServer


def _readall_pending_bytes(s: socket.socket) -> bytes:
	"""read all pending bytes from socket"""
	r = b""
	while chunk := s.recv(1024):
		r += chunk
	return r


class StartTlsTests(unittest.TestCase):
	def test_smtp_protocol_failure_is_wrapped_with_context(self):
		sock = Mock(family=socket.AF_INET)
		error = smtplib.SMTPException("greeting failed")

		with patch("certificate_watcher.starttls._smtp_starttls", side_effect=error):
			with self.assertRaises(cw_starttls.StartTLSError) as raised:
				cw_starttls.starttls(sock, "smtp", Mock())

		self.assertEqual(raised.exception.protocol, "smtp")
		self.assertIs(raised.exception.exception, error)

	def test_imap_protocol_failure_is_wrapped_with_context(self):
		sock = Mock(family=socket.AF_INET)
		error = imaplib.IMAP4.error("STARTTLS rejected")

		with patch("certificate_watcher.starttls._imap_starttls", side_effect=error):
			with self.assertRaises(cw_starttls.StartTLSError) as raised:
				cw_starttls.starttls(sock, "imap", Mock())

		self.assertEqual(raised.exception.protocol, "imap")
		self.assertIs(raised.exception.exception, error)

	def test_ssl_verification_failure_passes_through_for_recovery(self):
		sock = Mock(family=socket.AF_INET)
		error = ssl.SSLError("certificate verify failed")

		with patch("certificate_watcher.starttls._smtp_starttls", side_effect=error):
			with self.assertRaises(ssl.SSLError) as raised:
				cw_starttls.starttls(sock, "smtp", Mock())

		self.assertIs(raised.exception, error)


class StartTlsLoopbackTests(unittest.TestCase):
	"""Runs the real smtplib and imaplib against fake servers to detect library changes
	that break the hooks in certificate_watcher.starttls."""

	def _starttls(self, server, protocol, strict):
		context = cw_certificate.create_ssl_context(strict)
		sock = socket.create_connection((server.host, server.port), timeout=10)
		try:
			return cw_starttls.starttls(sock, protocol, context, remote_host=server.host)
		except BaseException:
			sock.close()
			raise

	def _assert_upgrades_to_tls(self, server_class, protocol, stopcmd: str|None=None):
		with server_class() as server:
			with self._starttls(server, protocol, strict=False) as ssl_socket:
				self.assertIsInstance(ssl_socket, ssl.SSLSocket)
				peer_cert = ssl_socket.getpeercert(binary_form=True)
				self.assertIsNotNone(peer_cert); assert peer_cert
				cert = cryptography.x509.load_der_x509_certificate(peer_cert)
				self.assertEqual(cert.subject.rfc4514_string(), f"CN={CERT_COMMON_NAME}")
				if stopcmd:
					ssl_socket.sendall(stopcmd.encode() + b"\r\n")
					_readall_pending_bytes(ssl_socket)
		self.assertIsNone(server.error)

	def _assert_untrusted_certificate_is_rejected(self, server_class, protocol):
		with server_class() as server:
			with self.assertRaises(ssl.SSLCertVerificationError):
				self._starttls(server, protocol, strict=True)

	def test_smtp_starttls_upgrades_connection(self):
		self._assert_upgrades_to_tls(FakeSmtpServer, "smtp", "QUIT")

	def test_imap_starttls_upgrades_connection(self):
		self._assert_upgrades_to_tls(FakeImapServer, "imap", "a001 LOGOUT")

	def test_smtp_strict_rejects_untrusted_certificate(self):
		self._assert_untrusted_certificate_is_rejected(FakeSmtpServer, "smtp")

	def test_imap_strict_rejects_untrusted_certificate(self):
		self._assert_untrusted_certificate_is_rejected(FakeImapServer, "imap")


if __name__ == "__main__":
	unittest.main()
