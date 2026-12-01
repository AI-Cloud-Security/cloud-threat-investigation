"""Connector contract shared by every cloud provider.

A connector pulls raw provider payloads (a CloudTrail file, an Event Hubs
message, a Pub/Sub message) and returns them with an acknowledgement token.
The service converts and stores the payloads first and only then calls
``acknowledge`` and persists the returned cursor, so delivery is
at-least-once and a crash never loses events. Re-delivered events are
idempotent because cases are deduplicated by event ID and evidence root.
"""
import importlib
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

MAX_PAYLOAD_BYTES = 16 * 1024 * 1024


class ConnectorError(RuntimeError):
    """A connection, permission or configuration problem the analyst must fix."""


class MissingDependencyError(ConnectorError):
    """The provider SDK is not installed."""


@dataclass
class Payload:
    """One unit of provider data and the token that acknowledges it."""
    content: bytes
    ack_token: Any
    source_ref: str


@dataclass
class PullResult:
    """Payloads to import, tokens to acknowledge without import, and the next cursor.

    ``rejected`` holds (token, reason) pairs for items that could not be read.
    They are reported and left unacknowledged so the provider retries them (or
    moves them to a dead-letter queue) without blocking the rest of the batch.
    """
    payloads: list[Payload] = field(default_factory=list)
    skipped: list[Any] = field(default_factory=list)
    cursor: dict[str, Any] = field(default_factory=dict)
    rejected: list[tuple[Any, str]] = field(default_factory=list)


class Connector(ABC):
    """Provider-neutral pull interface."""

    provider: str = ''
    source_format: str = ''

    def __init__(self, settings: dict[str, Any], client: Any = None):
        self.settings = settings
        self._client = client

    @property
    def client(self) -> Any:
        if self._client is None:
            self._client = self.create_client()
        return self._client

    @abstractmethod
    def create_client(self) -> Any:
        """Create the SDK-backed client. Tests inject a fake instead."""

    @abstractmethod
    def pull(self, cursor: dict[str, Any], max_items: int) -> PullResult:
        """Fetch new payloads starting after ``cursor``."""

    @abstractmethod
    def acknowledge(self, tokens: list[Any]) -> None:
        """Confirm that payloads were stored so the provider does not redeliver them."""

    @abstractmethod
    def check(self) -> str:
        """Verify connectivity and permissions; return a short description."""

    def describe(self) -> str:
        """Human-readable source, e.g. a queue URL. Never includes secrets."""
        return self.provider


def require(module: str, extra: str, package: str) -> Any:
    """Import an optional SDK or explain how to install it."""
    try:
        return importlib.import_module(module)
    except ImportError as error:
        raise MissingDependencyError(
            f'The {package} package is required for this connection. Install it with '
            f'"pip install cloud-threat-investigation[{extra}]" or "pip install {package}".') from error


def bounded(content: bytes, source_ref: str) -> bytes:
    if len(content) > MAX_PAYLOAD_BYTES:
        raise ConnectorError(f'{source_ref} exceeds the 16 MiB payload limit.')
    return content
