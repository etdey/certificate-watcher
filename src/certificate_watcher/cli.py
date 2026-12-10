"""
Command-line interface for the certificate watcher.

Copyright (c) 2026 Eric Dey. All rights reserved.
"""

import argparse
import shlex
import sys
from importlib.metadata import metadata

import certificate_watcher.certificate as cw_certificate
import certificate_watcher.checker as cw_checker
import certificate_watcher.config as cw_config
import certificate_watcher.reporting as cw_reporting


_project_name_ = "certificate-watcher"  # must match the pyproject.toml name
_package_metadata = metadata(_project_name_)
_package_version_ = f"{_package_metadata['Name']} {_package_metadata['Version']}"


def report_console(options: argparse.Namespace, good_certs, warn_certs, crit_certs, endpoint_failures) -> None:

    if endpoint_failures:
        print("\nEndpoint Failures:")
        for failure in endpoint_failures:
            starttls = f" (starttls: {failure.cw_starttls})" if failure.cw_starttls else ""
            print(f"  Endpoint {failure.host}:{failure.port}{starttls}")
            print(f"    Description: {failure.cw_description}")
            print(f"    Error: {failure.error_type}; {failure.message}")
            print()

    groups: list[tuple[str, list[cw_certificate.CertificateSummary]]] = [
        ('Critical Certificates', crit_certs),
        ('Warning Certificates', warn_certs),
        ('Good Certificates', good_certs),
    ]

    for group_name, certs in groups:
        if len(certs) == 0:
            continue

        print(f"\n{group_name}:")
        for cert in certs:
            starttls = f" (starttls: {cert.cw_starttls})" if cert.cw_starttls else ""
            unvalidated = " (unvalidated)" if not cert.validated else ""

            started_text = "None"
            if cert.time_since_valid is not None:
                days_ago = f"{cw_reporting.plural(cert.time_since_valid.days, 'day')} ago"
                started_text = f"{cert.not_before}, ({cert.time_since_valid.days} {days_ago})"

            expires_text = "None"
            if cert.time_until_expiration is not None:
                days_left = f"{cw_reporting.plural(cert.time_until_expiration.days, 'day')} left"
                expires_text = f"{cert.not_after}, ({cert.time_until_expiration.days} {days_left})"

            verification_text = ""
            if cert.verification_error:
                verif_label = cw_certificate.verification_label(cert.verify_code)
                verification_text = f"{verif_label}; {cert.verification_error}"

            print(f"  Certificate for {cert.host}:{cert.port}{starttls}")
            print(f"    Description: {cert.cw_description}")
            print(f"    Subject: {cert.subject}{unvalidated}")
            print(f"    Issuer: {cert.issuer}")
            print(f"    Started: {started_text}")
            print(f"    Expires: {expires_text}")
            if verification_text:
                print(f"    Verification: {verification_text}")
            print()


def main(argv: list[str] | None = None) -> int:
    if argv is None:  # launched directly from pyproject.toml scripts section
        argv = sys.argv

    description = """Watch SSL/TLS certificates for expiration."""
    epilog = """"""

    report_choices = ["good", "warning", "critical"]

    parser = argparse.ArgumentParser(description=description, epilog=epilog)

    # Special case handling for VSCode launch.json argsExpand option
    if len(argv) > 1 and argv[1] == '--argsExpand':
        argv.pop(1)  # remove --argsExpand
        if len(argv) > 1:  # still have args to expand
            additionalArgs = ' '.join(argv[1:])
            argv = argv[:1] + shlex.split(additionalArgs)

    # global options
    parser.add_argument("--version", action="version", version=_package_version_)
    parser.add_argument("--config", "-c", metavar="FILE", required=True, help="YAML configuration file")
    parser.add_argument("--console", action="store_true", help="output to console only")
    parser.add_argument("--report", "-r", action="append", choices=report_choices, help="groups to report; multiples allowed (default: all groups)")

    options = parser.parse_args(argv[1:])

    cert_config = cw_config.read_config(options.config)

    # default to all reporting groups if no specific groups requested
    if options.report is None or len(options.report) == 0:
        options.report = report_choices

    good_certs, warn_certs, crit_certs, endpoint_failures = cw_checker.check_endpoints(options, cert_config)

    if options.console:
        report_console(options, good_certs, warn_certs, crit_certs, endpoint_failures)
    else:
        try:
            cw_reporting.send_reports(options, cert_config, good_certs, warn_certs, crit_certs, endpoint_failures)
        except Exception as e:
            error_type = type(e).__name__
            print(f"Report delivery failed. Error: {error_type}; {e}", file=sys.stderr)
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
