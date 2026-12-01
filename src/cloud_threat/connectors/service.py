"""Run connections: pull, convert, store, then acknowledge and checkpoint."""
import json
import logging
import threading
from concurrent.futures import Future, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from typing import Any, Callable

from cloud_threat.adapters import convert, load_config
from cloud_threat.workflow.database import now
from cloud_threat.workflow.store import InvestigationStore

from .aws import AwsS3SqsConnector
from .azure import AzureEventHubConnector
from .base import Connector, ConnectorError
from .gcp import GcpPubSubConnector
from .registry import ConnectionRegistry

LOG = logging.getLogger(__name__)
CONNECTORS: dict[str, type[Connector]] = {'aws': AwsS3SqsConnector, 'azure': AzureEventHubConnector, 'gcp': GcpPubSubConnector}
ClientFactory = Callable[[dict[str, Any]], Any]


class SyncInProgress(ConnectorError):
    """Another sync of the same connection is running."""


def encode(record: dict[str, Any]) -> bytes:
    """Deterministic record bytes, identical to file imports, so redelivery is idempotent."""
    return json.dumps(record, ensure_ascii=False, separators=(',', ':')).encode('utf8')


def count(number: int, noun: str) -> str:
    return f"{number} {noun}{'' if number == 1 else 's'}"


def friendly(error: Exception) -> str:
    text = str(error).strip() or type(error).__name__
    return text if len(text) <= 500 else text[:497] + '...'


class ConnectorService:
    def __init__(self, store: InvestigationStore, registry: ConnectionRegistry,
                 client_factories: dict[str, ClientFactory] | None = None):
        self.store = store
        self.registry = registry
        self.client_factories = client_factories or {}
        self._locks: dict[str, threading.Lock] = {}
        self._guard = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._pool: ThreadPoolExecutor | None = None
        self._running: dict[str, Future] = {}

    def connector(self, connection: dict[str, Any]) -> Connector:
        factory = self.client_factories.get(connection['provider'])
        settings = connection['settings']
        return CONNECTORS[connection['provider']](settings, client=factory(settings) if factory else None)

    def _lock(self, connection_id: str) -> threading.Lock:
        with self._guard:
            return self._locks.setdefault(connection_id, threading.Lock())

    def test(self, connection_id: str) -> str:
        connection = self.registry.get(connection_id)
        try:
            return self.connector(connection).check()
        except ConnectorError:
            raise
        except Exception as error:
            raise ConnectorError(f'Connection test failed: {friendly(error)}') from error

    def sync(self, connection_id: str) -> dict[str, Any]:
        lock = self._lock(connection_id)
        if not lock.acquire(blocking=False):
            raise SyncInProgress('A sync for this connection is already running.')
        try:
            return self._sync(self.registry.get(connection_id))
        finally:
            lock.release()

    def _sync(self, connection: dict[str, Any]) -> dict[str, Any]:
        connection_id = connection['id']
        started = now()
        self.registry.update_state(connection_id, status='running', last_run_at=started)
        try:
            connector = self.connector(connection)
            pulled = connector.pull(connection['state']['cursor'], connection['max_items'])
            settings = load_config(connection['adapter_settings'])
            records: list[bytes] = []
            failed_tokens: set[Any] = {token for token, _ in pulled.rejected}
            rejected: list[str] = [reason for _, reason in pulled.rejected]
            for payload in pulled.payloads:
                try:
                    records.extend(encode(record) for record in convert(payload.content, connector.source_format, settings))
                except ValueError as error:
                    failed_tokens.add(payload.ack_token)
                    rejected.append(f'{payload.source_ref}: {friendly(error)}')
            summary = {'created': 0, 'updated': 0, 'unchanged': 0, 'case_ids': []}
            if records:
                source = {'connection': connection['name'], 'connection_id': connection_id,
                          'provider': connection['provider'], 'source': connector.describe(),
                          'source_format': connector.source_format, 'adapter_settings': connection['adapter_settings'],
                          'reference': f"{connection['provider']}:{connector.describe()}"[:250],
                          'payloads': [payload.source_ref for payload in pulled.payloads][:50]}
                summary = self.store.ingest(records, f"Connector: {connection['name']}"[:100], source,
                                            connection['policy'], connection['incident_window_hours'])
            stored_tokens = [payload.ack_token for payload in pulled.payloads if payload.ack_token not in failed_tokens]
            connector.acknowledge(stored_tokens + pulled.skipped)
            message = (f"{count(len(pulled.payloads), 'payload')}, {count(len(records), 'event')}; "
                       f"{count(summary['created'], 'incident')} created, {summary['updated']} updated"
                       + (f"; {count(len(rejected), 'payload')} rejected" if rejected else ''))
            state = self.registry.update_state(
                connection_id, cursor=pulled.cursor, status='warning' if rejected else 'ok',
                last_success_at=now(), last_error='; '.join(rejected[:3]), last_message=message,
                add_runs=1, add_payloads_received=len(pulled.payloads), add_payloads_rejected=len(rejected),
                add_records_imported=len(records), add_cases_created=summary['created'], add_cases_updated=summary['updated'])
            LOG.info('Connection %s synced: %s', connection['name'], message)
            return {'connection_id': connection_id, 'payloads': len(pulled.payloads), 'records': len(records),
                    'rejected': rejected, **summary, 'state': state}
        except Exception as error:
            self.registry.update_state(connection_id, status='error', last_error=friendly(error), add_runs=1)
            LOG.warning('Connection %s failed: %s', connection['name'], friendly(error))
            if isinstance(error, (ConnectorError, ValueError)):
                raise
            raise ConnectorError(f'Sync failed: {friendly(error)}') from error

    def due(self, at: datetime | None = None) -> list[str]:
        at = at or datetime.now(timezone.utc)
        ready = []
        for connection in self.registry.list():
            if not connection['enabled']:
                continue
            last = connection['state']['last_run_at']
            if last is None or (at - datetime.fromisoformat(last)).total_seconds() >= connection['interval_minutes'] * 60:
                ready.append(connection['id'])
        return ready

    def _sync_quietly(self, connection_id: str) -> None:
        try:
            self.sync(connection_id)
        except Exception:  # Failures are recorded in the connection state.
            pass

    def run_due(self) -> None:
        """Sync every due connection. Without a running scheduler, syncs run one after another."""
        if self._pool is None:
            for connection_id in self.due():
                self._sync_quietly(connection_id)
            return
        # Connections sync in parallel so one slow source does not delay the others;
        # a connection whose previous sync is still running is not started again.
        self._running = {key: future for key, future in self._running.items() if not future.done()}
        for connection_id in self.due():
            if connection_id not in self._running:
                self._running[connection_id] = self._pool.submit(self._sync_quietly, connection_id)

    def start(self, poll_seconds: float = 15.0, workers: int = 4) -> None:
        if self._thread and self._thread.is_alive():
            return
        recovered = self.registry.recover_interrupted()
        if recovered:
            LOG.warning('Marked %d interrupted connection sync(s) for retry.', len(recovered))
        self._stop.clear()
        self._pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix='connector-sync')

        def loop() -> None:
            while not self._stop.wait(poll_seconds):
                self.run_due()

        self._thread = threading.Thread(target=loop, name='connector-scheduler', daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 30.0) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=timeout)
        if self._pool:
            # Let running syncs finish (bounded) so they are not left marked as interrupted.
            self._pool.shutdown(wait=False, cancel_futures=True)
            wait(list(self._running.values()), timeout=timeout)
            self._pool = None
        self._running = {}
