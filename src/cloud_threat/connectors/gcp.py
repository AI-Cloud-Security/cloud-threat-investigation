"""Google Cloud Audit Logs routed through a log sink to Cloud Pub/Sub.

Create a log sink with a Pub/Sub topic as its destination and a pull
subscription on that topic. Each message carries one LogEntry as JSON.
Messages are acknowledged only after their entries are stored; unacknowledged
messages are redelivered by Pub/Sub after the subscription's ack deadline.
"""
import re
from typing import Any

from .base import Connector, ConnectorError, Payload, PullResult, bounded, require

SUBSCRIPTION = re.compile(r'^projects/[a-z][a-z0-9-]{4,28}[a-z0-9]/subscriptions/[A-Za-z][\w.~+%-]{2,254}$')


def validate(settings: dict[str, Any]) -> dict[str, Any]:
    subscription = str(settings.get('subscription', '')).strip()
    if not SUBSCRIPTION.match(subscription):
        raise ValueError('Enter the full subscription path, e.g. projects/acme-security/subscriptions/audit-logs-pull.')
    return {'subscription': subscription}


class PubSubClient:
    """Thin wrapper over google-cloud-pubsub so the connector logic can be tested without Google Cloud."""

    def __init__(self, settings: dict[str, Any]):
        pubsub = require('google.cloud.pubsub_v1', 'gcp', 'google-cloud-pubsub')
        self.subscription = settings['subscription']
        self.client = pubsub.SubscriberClient()

    def pull(self, max_messages: int, timeout: float) -> list[dict[str, Any]]:
        exceptions = require('google.api_core.exceptions', 'gcp', 'google-cloud-pubsub')
        try:
            response = self.client.pull(request={'subscription': self.subscription, 'max_messages': max_messages},
                                        timeout=timeout)
        except exceptions.DeadlineExceeded:
            return []
        return [{'ack_id': item.ack_id, 'message_id': item.message.message_id, 'data': bytes(item.message.data)}
                for item in response.received_messages]

    def acknowledge(self, ack_ids: list[str]) -> None:
        for start in range(0, len(ack_ids), 1000):
            self.client.acknowledge(request={'subscription': self.subscription, 'ack_ids': ack_ids[start:start + 1000]})

    def check(self) -> dict[str, Any]:
        subscription = self.client.get_subscription(request={'subscription': self.subscription})
        return {'topic': subscription.topic, 'ack_deadline_seconds': subscription.ack_deadline_seconds}


class GcpPubSubConnector(Connector):
    provider = 'gcp'
    source_format = 'gcp'

    def create_client(self) -> Any:
        return PubSubClient(self.settings)

    def describe(self) -> str:
        return self.settings['subscription']

    def pull(self, cursor: dict[str, Any], max_items: int) -> PullResult:
        result = PullResult(cursor=dict(cursor))
        for message in self.client.pull(max_items, timeout=10.0):
            source_ref = f"pubsub://{self.settings['subscription']}#{message['message_id']}"
            if not message['data'].strip():
                result.skipped.append(message['ack_id'])
                continue
            result.payloads.append(Payload(content=bounded(message['data'], source_ref), ack_token=message['ack_id'],
                                           source_ref=source_ref))
        return result

    def acknowledge(self, tokens: list[Any]) -> None:
        if tokens:
            self.client.acknowledge(list(dict.fromkeys(tokens)))

    def check(self) -> str:
        details = self.client.check()
        if not details.get('topic'):
            raise ConnectorError('The subscription has no topic.')
        return f"Connected to the subscription on topic {details['topic']}."
