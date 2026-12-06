"""
Configuration loading and validation.

Copyright (c) 2026 Eric Dey. All rights reserved.
"""

import os
import pathlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Protocol

import yaml

import certificate_watcher.certificate as cw_certificate


class _Readable(Protocol):
    def read(self) -> str: ...


@dataclass
class WatchTarget:
    id: str
    host: str
    port: int
    description: str = ""
    starttls: str | None = None
    strict: bool = True


@dataclass
class GeneralSettings:
    warning_days: int = 30
    critical_days: int = 10
    connection_timeout: int = cw_certificate.CONNECTION_TIMEOUT_DEFAULT

    def __post_init__(self):
        if self.warning_days <= self.critical_days:
            raise ValueError("warning_days must be greater than critical_days")
        if (
            isinstance(self.connection_timeout, bool)
            or not isinstance(self.connection_timeout, int)
            or not cw_certificate.CONNECTION_TIMEOUT_MIN <= self.connection_timeout <= cw_certificate.CONNECTION_TIMEOUT_MAX
        ):
            raise ValueError(
                "config.connection_timeout must be an integer between "
                f"{cw_certificate.CONNECTION_TIMEOUT_MIN} and "
                f"{cw_certificate.CONNECTION_TIMEOUT_MAX}"
            )


@dataclass
class EmailNotification:
    # discriminator kept for cheap future extension to other notification types
    type: str
    from_address: str
    to_address: str
    from_name: str = ""
    to_name: str = ""


@dataclass
class MailhostConfig:
    host: str
    port: int = 25
    user: str | None = None
    password: str | None = None
    secure_auth: bool = True


@dataclass
class NotificationsConfig:
    destinations: list[EmailNotification] = field(default_factory=list)
    mailhost: MailhostConfig | None = None


@dataclass
class AppConfig:
    watch: list[WatchTarget] = field(default_factory=list)
    settings: GeneralSettings = field(default_factory=GeneralSettings)
    notifications: NotificationsConfig = field(default_factory=NotificationsConfig)


def _load_document(source: str | os.PathLike | _Readable) -> dict:
    # Look for a path-like configuration source.
    if isinstance(source, os.PathLike):
        with pathlib.Path(source).open(encoding="utf-8") as config_file:
            document = yaml.safe_load(config_file)
    # Treat strings as file paths when they exist, otherwise as YAML text.
    elif isinstance(source, str):
        path = pathlib.Path(source)
        # Look for a string containing an existing configuration file path.
        if path.is_file():
            with path.open(encoding="utf-8") as config_file:
                document = yaml.safe_load(config_file)
        else:
            document = yaml.safe_load(source)
    # Look for a readable file-like object.
    elif hasattr(source, "read"):
        document = yaml.safe_load(source.read())
    else:
        raise TypeError("source must be a path, YAML string, or file-like object")

    # Require the parsed configuration to be a top-level mapping.
    if not isinstance(document, Mapping):
        raise ValueError("configuration must contain a YAML mapping")

    return dict(document)


def _build_watch_targets(entries: list) -> list[WatchTarget]:
    targets = []
    for index, entry in enumerate(entries):
        missing = [key for key in ("id", "host", "port") if key not in entry]
        if missing:
            raise ValueError(f"watch entry {index} ({entry.get('id', '?')!r}) is missing required field(s): {', '.join(missing)}")

        use_strict = not entry.get("unsafe_validation", False)  # strict is inverse of unsafe_validation
        targets.append(
            WatchTarget(
                id = entry["id"],
                host = entry["host"],
                port = entry["port"],
                description = entry.get("description", ""),
                starttls = entry.get("starttls"),
                strict = use_strict,
            )
        )
    return targets


def _build_general_settings(section: dict) -> GeneralSettings:
    fields = ("warning_days", "critical_days", "connection_timeout")
    return GeneralSettings(**{field: section[field] for field in fields if field in section})


def _build_notifications_config(section: dict) -> NotificationsConfig:
    sources = section.get("source", {})
    email_source = sources.get("email")
    mailhost = None
    if email_source is not None and email_source.get("mailhost") is not None:
        mailhost_entry = email_source["mailhost"]
        if not isinstance(mailhost_entry, Mapping) or not mailhost_entry.get("host"):
            raise ValueError("notifications.source.email.mailhost is missing required field: host")
        mailhost = MailhostConfig(
            host=mailhost_entry["host"],
            port=mailhost_entry.get("port", 25),
            user=mailhost_entry.get("user"),
            password=mailhost_entry.get("password"),
            secure_auth=mailhost_entry.get("secure_auth", True),
        )

    destinations = []
    for index, entry in enumerate(section.get("destinations", [])):
        notification_type = entry.get("type")
        # only "email" is implemented; other types will need their own dataclass and branch here
        if notification_type != "email":
            raise ValueError(f"destination {index} has unsupported notification type: {notification_type!r}")

        source_entry = sources.get(notification_type)
        if source_entry is None:
            raise ValueError(f"destination {index} has no matching notifications.source.{notification_type} entry")

        if notification_type == "email" and mailhost is None:
            raise ValueError("notifications.source.email.mailhost is missing required field: host")

        from_address = source_entry.get("address")
        to_address = entry.get("address")
        if not from_address:
            raise ValueError(f"notifications.source.{notification_type} is missing required field: address")
        if not to_address:
            raise ValueError(f"destination {index} is missing required field: address")

        destinations.append(
            EmailNotification(
                type=notification_type,
                from_address=from_address,
                to_address=to_address,
                from_name=source_entry.get("from", ""),
                to_name=entry.get("to", ""),
            )
        )
    return NotificationsConfig(destinations=destinations, mailhost=mailhost)


def _parse_config(document: dict) -> AppConfig:
    try:
        return AppConfig(
            watch=_build_watch_targets(document.get("watch", [])),
            settings=_build_general_settings(document.get("config", {})),
            notifications=_build_notifications_config(document.get("notifications", {})),
        )
    except ValueError as error:
        raise ValueError(f"Invalid config: {error}") from error


def read_config(source: str | os.PathLike | _Readable) -> AppConfig:
    return _parse_config(_load_document(source))
