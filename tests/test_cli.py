"""
Tests for command-line reporting.

Copyright (c) 2026 Eric Dey. All rights reserved.
"""

import unittest
from argparse import Namespace
from io import StringIO
from unittest.mock import patch

from certificate_watcher.certificate import EndpointFailure
from certificate_watcher.cli import report_console


class ConsoleReportTests(unittest.TestCase):
	def test_endpoint_failures_are_reported(self):
		"""this test is somewhat fragile because of output text matching"""
		failure = EndpointFailure(
			host = "missing.example.test",
			port = 443,
			error_type = "host lookup",
			message = "name or service not known",
			cw_description = "Missing endpoint",
		)

		with patch("sys.stdout", new_callable=StringIO) as output:
			report_console(
				Namespace(report=["good"]),
				[],
				[],
				[],
				[failure],
			)

		rendered = output.getvalue()
		self.assertIn("Endpoint Failures:", rendered)
		self.assertIn("missing.example.test:443", rendered)
		self.assertIn("host lookup", rendered)
		self.assertIn("name or service not known", rendered)

	def test_endpoint_failures_are_reported_when_certificate_groups_are_filtered(self):
		"""this test is somewhat fragile because of output text matching"""
		failure = EndpointFailure("missing.example.test", 443, "host lookup", "not found")

		with patch("sys.stdout", new_callable=StringIO) as output:
			report_console(Namespace(report=[]), [], [], [], [failure])

		self.assertIn("Endpoint Failures:", output.getvalue())


if __name__ == "__main__":
	unittest.main()
