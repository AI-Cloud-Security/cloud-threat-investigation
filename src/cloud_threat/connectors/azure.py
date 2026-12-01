"""Azure Monitor resource logs streamed to Azure Event Hubs.

Configure a diagnostic setting (Activity Log and/or Storage read/write logs)
to stream to an event hub. Each event body is the ``{"records": [...]}``
document Azure Monitor emits.

Event Hubs has no per-message acknowledgement, so this connector keeps its own
checkpoint: the last processed sequence number for every partition. The
checkpoint is saved only after events are stored. On the first run with
``start: latest`` the connector records each partition's current position so
that events arriving between syncs are never missed.
"""
import os
import re
import threading
from typing import Any

from .base import Connector, ConnectorError, Payload, PullResult, bounded, require

NAMESPACE = re.compile(r'^[a-z0-9][a-z0-9-]{4,48}[a-z0-9]\.servicebus\.(windows\.net|chinacloudapi\.cn|usgovcloudapi\.net)$')
HUB = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,255}$')
ENV_NAME = re.compile(r'^[A-Za-z_][A-Za-z0-9_]{0,127}$')


def validate(settings: dict[str, Any]) -> dict[str, Any]:
    namespace = str(settings.get('namespace', '')).strip().lower()
    hub = str(settings.get('eventhub', '')).strip()
    group = str(settings.get('consumer_group') or '$Default').strip()
    auth = settings.get('auth') or 'entra'
    start = settings.get('start') or 'latest'
    if not NAMESPACE.match(namespace):
        raise ValueError('Enter the Event Hubs namespace host name, e.g. contoso-logs.servicebus.windows.net.')
    if not HUB.match(hub):
        raise ValueError('Enter the event hub name, e.g. insights-activity-logs.')
    if not group or len(group) > 256:
        raise ValueError('Enter the consumer group, e.g. $Default.')
    if auth not in ('entra', 'connection_string'):
        raise ValueError('Authentication must be Microsoft Entra ID or a connection string from an environment variable.')
    env = str(settings.get('connection_string_env') or '').strip()
    if auth == 'connection_string' and not ENV_NAME.match(env):
        raise ValueError('Enter the name of the environment variable that holds the connection string.')
    if start not in ('latest', 'earliest'):
        raise ValueError('The start position must be latest or earliest.')
    return {'namespace': namespace, 'eventhub': hub, 'consumer_group': group, 'auth': auth,
            'connection_string_env': env if auth == 'connection_string' else '', 'start': start}


class EventHubClient:
    """Thin wrapper over azure-eventhub so the connector logic can be tested without Azure."""

    def __init__(self, settings: dict[str, Any]):
        self.settings = settings
        self.sdk = require('azure.eventhub', 'azure', 'azure-eventhub')

    def _client(self) -> Any:
        settings = self.settings
        consumer = self.sdk.EventHubConsumerClient
        if settings['auth'] == 'connection_string':
            value = os.environ.get(settings['connection_string_env'])
            if not value:
                raise ConnectorError(f"Environment variable {settings['connection_string_env']} is not set.")
            return consumer.from_connection_string(value, consumer_group=settings['consumer_group'],
                                                   eventhub_name=settings['eventhub'])
        identity = require('azure.identity', 'azure', 'azure-identity')
        return consumer(fully_qualified_namespace=settings['namespace'], eventhub_name=settings['eventhub'],
                        consumer_group=settings['consumer_group'], credential=identity.DefaultAzureCredential())

    def partition_ids(self) -> list[str]:
        with self._client() as client:
            return list(client.get_partition_ids())

    def latest_sequence(self, partition_id: str) -> int:
        with self._client() as client:
            return int(client.get_partition_properties(partition_id)['last_enqueued_sequence_number'])

    def read(self, partition_id: str, after: int | None, max_events: int, wait_seconds: int) -> list[tuple[int, bytes]]:
        client = self._client()
        received: list[Any] = []
        errors: list[Exception] = []
        done = threading.Event()

        def on_batch(_context: Any, batch: list[Any]) -> None:
            received.extend(batch)
            done.set()

        def on_error(_context: Any, error: Exception) -> None:
            errors.append(error)
            done.set()

        options = {'on_event_batch': on_batch, 'on_error': on_error, 'partition_id': partition_id,
                   'max_batch_size': max_events, 'max_wait_time': wait_seconds,
                   'starting_position': '-1' if after is None else after, 'starting_position_inclusive': False}
        worker = threading.Thread(target=client.receive_batch, kwargs=options, daemon=True)
        worker.start()
        done.wait(wait_seconds + 30)
        client.close()
        worker.join(10)
        if errors:
            raise ConnectorError(f'Event Hubs error on partition {partition_id}: {errors[0]}')
        return [(int(event.sequence_number), event.body_as_str(encoding='UTF-8').encode('utf8')) for event in received]

    def check(self) -> dict[str, Any]:
        with self._client() as client:
            return dict(client.get_eventhub_properties())


class AzureEventHubConnector(Connector):
    provider = 'azure'
    source_format = 'azure'

    def create_client(self) -> Any:
        return EventHubClient(self.settings)

    def describe(self) -> str:
        return f"{self.settings['namespace']}/{self.settings['eventhub']} ({self.settings['consumer_group']})"

    def pull(self, cursor: dict[str, Any], max_items: int) -> PullResult:
        positions = dict(cursor.get('partitions', {}))
        result = PullResult()
        budget = max_items
        for partition in self.client.partition_ids():
            if budget <= 0:
                break
            if partition not in positions:
                latest = self.client.latest_sequence(partition) if self.settings['start'] == 'latest' else -1
                positions[partition] = latest if latest >= 0 else None
            events = self.client.read(partition, positions[partition], budget, wait_seconds=2)
            for sequence, body in events:
                source_ref = f"eventhub://{self.settings['namespace']}/{self.settings['eventhub']}/{partition}#{sequence}"
                result.payloads.append(Payload(content=bounded(body, source_ref), ack_token=(partition, sequence),
                                               source_ref=source_ref))
                positions[partition] = sequence if positions[partition] is None else max(positions[partition], sequence)
            budget -= len(events)
        result.cursor = {'partitions': positions}
        return result

    def acknowledge(self, tokens: list[Any]) -> None:
        """Event Hubs has no acknowledgement; the saved cursor is the checkpoint."""

    def check(self) -> str:
        properties = self.client.check()
        partitions = properties.get('partition_ids') or self.client.partition_ids()
        return f"Connected to event hub {self.settings['eventhub']} with {len(partitions)} partitions."
