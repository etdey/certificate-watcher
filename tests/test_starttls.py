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

import certificate_watcher.starttls as cw_starttls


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


if __name__ == "__main__":
	unittest.main()
