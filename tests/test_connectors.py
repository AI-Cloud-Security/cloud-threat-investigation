"""Live connectors: AWS S3/SQS, Azure Event Hubs and Google Pub/Sub against mocked services."""
import gzip
import importlib.util
import json
import os
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from cloud_threat.connectors import (ConnectionRegistry, ConnectorError, ConnectorService, MissingDependencyError,
                                     validate_connection)
from cloud_threat.connectors import azure as azure_module
from cloud_threat.connectors import gcp as gcp_module
from cloud_threat.connectors.aws import AwsS3SqsConnector, object_references
from cloud_threat.core.evidence import RESOURCE_ROOT
from cloud_threat.web.application import make_application
from cloud_threat.workflow.store import InvestigationStore, NotFoundError

SAMPLES = RESOURCE_ROOT / 'samples'
QUEUE = 'https://sqs.us-east-1.amazonaws.com/111122223333/cloudtrail-events'
NAMESPACE = 'contoso-logs.servicebus.windows.net'
SUBSCRIPTION = 'projects/acme-security/subscriptions/audit-logs-pull'
CLOUDTRAIL = json.loads((SAMPLES / 'cloudtrail_sample.json').read_text())
AZURE = json.loads((SAMPLES / 'azure_sample.json').read_text())
GCP = json.loads((SAMPLES / 'gcp_sample.json').read_text())


def s3_message(bucket, key):
    return json.dumps({'Records': [{'eventSource': 'aws:s3', 's3': {'bucket': {'name': bucket}, 'object': {'key': key}}}]})


class FakeSqsS3:
    """SQS redelivers every message until it is deleted; S3 serves stored objects.

    Received messages stay hidden (in flight) for the rest of a sync. A new sync
    starts with a long poll (wait_seconds > 0), by which time the visibility
    timeout of undeleted messages is treated as expired.
    """

    def __init__(self):
        self.messages, self.objects, self.deleted, self.inflight, self.calls = [], {}, [], set(), []

    def add(self, body):
        receipt = f'r{len(self.messages)}'
        self.messages.append({'id': f'm{len(self.messages)}', 'receipt': receipt, 'body': body})
        return receipt

    def receive(self, max_messages, wait_seconds):
        self.calls.append(max_messages)
        if wait_seconds:
            self.inflight.clear()
        batch = [m for m in self.messages if m['receipt'] not in self.deleted and m['id'] not in self.inflight][:max_messages]
        self.inflight.update(m['id'] for m in batch)
        return batch

    def get_object(self, bucket, key):
        return self.objects[(bucket, key)]

    def delete(self, receipts):
        self.deleted.extend(receipts)

    def check(self):
        return {'ApproximateNumberOfMessages': str(len(self.messages) - len(self.deleted))}


class FakeEventHub:
    def __init__(self, partitions=('0', '1')):
        self.partitions = {pid: [] for pid in partitions}

    def publish(self, partition, body):
        events = self.partitions[partition]
        events.append((len(events), json.dumps(body).encode()))

    def partition_ids(self):
        return list(self.partitions)

    def latest_sequence(self, partition):
        return len(self.partitions[partition]) - 1

    def read(self, partition, after, max_events, wait_seconds):
        return [e for e in self.partitions[partition] if after is None or e[0] > after][:max_events]

    def check(self):
        return {'partition_ids': list(self.partitions)}


class FakePubSub:
    def __init__(self):
        self.messages, self.acked = [], []

    def publish(self, data):
        self.messages.append({'ack_id': f'a{len(self.messages)}', 'message_id': str(len(self.messages)), 'data': data})

    def pull(self, max_messages, timeout):
        return [m for m in self.messages if m['ack_id'] not in self.acked][:max_messages]

    def acknowledge(self, ack_ids):
        self.acked.extend(ack_ids)

    def check(self):
        return {'topic': 'projects/acme-security/topics/audit-logs'}


class ConnectorTestCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = InvestigationStore(self.temp.name)
        self.registry = ConnectionRegistry(self.temp.name)
        self.sqs, self.hub, self.pubsub = FakeSqsS3(), FakeEventHub(), FakePubSub()
        self.service = ConnectorService(self.store, self.registry, {
            'aws': lambda settings: self.sqs, 'azure': lambda settings: self.hub, 'gcp': lambda settings: self.pubsub})

    def tearDown(self):
        self.temp.cleanup()

    def aws(self, **extra):
        return self.registry.save({'name': 'Production trail', 'provider': 'aws',
                                   'settings': {'queue_url': QUEUE, 'region': 'us-east-1'},
                                   'adapter_settings': json.loads((SAMPLES / 'cloudtrail_settings.json').read_text()),
                                   'policy': json.loads((SAMPLES / 'cloudtrail_policy.json').read_text()), **extra})

    def azure(self, start='earliest'):
        return self.registry.save({'name': 'Azure activity', 'provider': 'azure',
                                   'settings': {'namespace': NAMESPACE, 'eventhub': 'insights-logs', 'start': start},
                                   'adapter_settings': json.loads((SAMPLES / 'azure_settings.json').read_text())})

    def gcp(self):
        return self.registry.save({'name': 'GCP audit', 'provider': 'gcp', 'settings': {'subscription': SUBSCRIPTION},
                                   'adapter_settings': json.loads((SAMPLES / 'gcp_settings.json').read_text())})

    def trail_file(self, key, records):
        self.sqs.objects[('trail-bucket', key)] = gzip.compress(json.dumps({'Records': records}).encode())
        return self.sqs.add(s3_message('trail-bucket', key))


class AwsConnectorTests(ConnectorTestCase):
    def test_sync_imports_gzip_trail_and_deletes_message(self):
        connection = self.aws()
        receipt = self.trail_file('AWSLogs/111122223333/CloudTrail/us-east-1/2026/10/31/file.json.gz', CLOUDTRAIL['Records'])
        result = self.service.sync(connection['id'])
        self.assertEqual((result['payloads'], result['records'], result['created']), (1, 5, 4))
        self.assertEqual(self.sqs.deleted, [receipt])
        state = self.registry.get(connection['id'])['state']
        self.assertEqual((state['status'], state['cases_created'], state['records_imported']), ('ok', 4, 5))
        risks = {case['principal']: case['risk_points'] for case in self.store.list_cases()}
        self.assertEqual(risks['anonymous'], 75)
        self.assertEqual(self.service.sync(connection['id'])['payloads'], 0)

    def test_audit_trail_records_the_connection(self):
        connection = self.aws()
        self.trail_file('AWSLogs/x/CloudTrail/us-east-1/f.json.gz', CLOUDTRAIL['Records'][:1])
        self.service.sync(connection['id'])
        entry = self.store.detail(self.store.list_cases()[0]['id'])['history'][0]['payload']
        self.assertEqual(entry['actor'], 'Connector: Production trail')
        self.assertEqual(entry['data']['source']['provider'], 'aws')
        self.assertIn('s3://trail-bucket/', entry['data']['source']['payloads'][0])

    def test_notification_shapes(self):
        direct = s3_message('b', 'AWSLogs/a%3Ab/file.json.gz')
        sns = json.dumps({'Type': 'Notification', 'Message': direct})
        cloudtrail_sns = json.dumps({'s3Bucket': 'b', 's3ObjectKey': ['k1.json.gz', 'k2.json.gz']})
        eventbridge = json.dumps({'detail-type': 'Object Created', 'detail': {'bucket': {'name': 'b'}, 'object': {'key': 'k.json.gz'}}})
        self.assertEqual(object_references(direct), [('b', 'AWSLogs/a:b/file.json.gz')])
        self.assertEqual(object_references(sns), [('b', 'AWSLogs/a:b/file.json.gz')])
        self.assertEqual(object_references(cloudtrail_sns), [('b', 'k1.json.gz'), ('b', 'k2.json.gz')])
        self.assertEqual(object_references(eventbridge), [('b', 'k.json.gz')])
        self.assertIsNone(object_references(json.dumps({'Event': 's3:TestEvent'})))
        with self.assertRaises(ConnectorError):
            object_references('not json')

    def test_test_events_and_digests_are_acknowledged_without_import(self):
        connection = self.aws()
        test_event = self.sqs.add(json.dumps({'Service': 'Amazon S3', 'Event': 's3:TestEvent'}))
        digest = self.sqs.add(s3_message('b', 'AWSLogs/1/CloudTrail-Digest/us-east-1/d.json.gz'))
        result = self.service.sync(connection['id'])
        self.assertEqual((result['payloads'], result['records']), (0, 0))
        self.assertEqual(set(self.sqs.deleted), {test_event, digest})

    def test_invalid_file_is_retried_and_reported(self):
        connection = self.aws()
        self.sqs.objects[('b', 'bad.json')] = b'{"Records": [{"eventID": "x"}]}'
        bad = self.sqs.add(s3_message('b', 'bad.json'))
        good = self.trail_file('good.json.gz', CLOUDTRAIL['Records'][:1])
        result = self.service.sync(connection['id'])
        self.assertEqual(len(result['rejected']), 1)
        self.assertIn(good, self.sqs.deleted)
        self.assertNotIn(bad, self.sqs.deleted)
        state = self.registry.get(connection['id'])['state']
        self.assertEqual((state['status'], state['payloads_rejected']), ('warning', 1))
        self.assertIn('s3://b/bad.json', state['last_error'])

    def test_oversized_gzip_is_rejected_without_full_inflation(self):
        connection = self.aws()
        self.sqs.objects[('b', 'huge.json.gz')] = gzip.compress(b' ' * (17 * 1024 * 1024))
        huge = self.sqs.add(s3_message('b', 'huge.json.gz'))
        result = self.service.sync(connection['id'])
        self.assertIn('16 MiB', result['rejected'][0])
        self.assertNotIn(huge, self.sqs.deleted)
        self.assertEqual(self.registry.get(connection['id'])['state']['status'], 'warning')

    def test_batch_size_is_honoured_beyond_the_sqs_limit_of_ten(self):
        connection = self.aws(max_items=25)
        records = CLOUDTRAIL['Records'][:1]
        receipts = [self.trail_file(f'f{index}.json.gz', records) for index in range(30)]
        result = self.service.sync(connection['id'])
        self.assertEqual(result['payloads'], 25)
        self.assertEqual(self.sqs.calls, [10, 10, 5])
        self.assertEqual(sorted(self.sqs.deleted), sorted(receipts[:25]))
        self.assertEqual(self.service.sync(connection['id'])['payloads'], 5)

    def test_sync_stops_when_the_queue_is_empty(self):
        connection = self.aws()
        self.trail_file('only.json.gz', CLOUDTRAIL['Records'][:1])
        self.assertEqual(self.service.sync(connection['id'])['payloads'], 1)
        self.assertEqual(self.sqs.calls, [10, 10])

    def test_unreadable_messages_do_not_block_the_batch(self):
        connection = self.aws()
        not_json = self.sqs.add('not json')
        missing = self.sqs.add(s3_message('b', 'deleted.json.gz'))
        malformed = self.sqs.add(json.dumps({'Records': [{'s3': {'bucket': {}}}]}))
        good = self.trail_file('good.json.gz', CLOUDTRAIL['Records'][:1])
        result = self.service.sync(connection['id'])
        self.assertEqual((result['payloads'], result['created']), (1, 1))
        self.assertEqual(self.sqs.deleted, [good])
        self.assertEqual(len(result['rejected']), 3)
        self.assertIn('s3://b/deleted.json.gz could not be read', result['rejected'][1])
        state = self.registry.get(connection['id'])['state']
        self.assertEqual((state['status'], state['payloads_rejected']), ('warning', 3))
        for receipt in (not_json, missing, malformed):
            self.assertNotIn(receipt, self.sqs.deleted)

    def test_failed_file_holds_back_its_whole_message(self):
        connection = self.aws()
        self.sqs.objects[('trail-bucket', 'k1.json.gz')] = gzip.compress(json.dumps({'Records': CLOUDTRAIL['Records'][:1]}).encode())
        receipt = self.sqs.add(json.dumps({'s3Bucket': 'trail-bucket', 's3ObjectKey': ['k1.json.gz', 'k2.json.gz']}))
        result = self.service.sync(connection['id'])
        self.assertEqual((result['payloads'], len(result['rejected'])), (0, 1))
        self.assertNotIn(receipt, self.sqs.deleted)

    def test_redelivery_is_idempotent(self):
        connection = self.aws()
        self.trail_file('f.json.gz', CLOUDTRAIL['Records'])
        self.service.sync(connection['id'])
        self.sqs.deleted.clear()  # simulate a lost delete: SQS redelivers the same file
        result = self.service.sync(connection['id'])
        self.assertEqual((result['created'], result['updated']), (0, 0))
        self.assertEqual(len(self.store.list_cases()), 4)

    def test_new_events_extend_an_open_incident(self):
        connection = self.aws()
        first, second = CLOUDTRAIL['Records'][1], CLOUDTRAIL['Records'][2]
        self.trail_file('one.json.gz', [first])
        self.service.sync(connection['id'])
        self.trail_file('two.json.gz', [second])
        result = self.service.sync(connection['id'])
        self.assertEqual((result['created'], result['updated']), (0, 1))
        case = self.store.list_cases()[0]
        self.assertEqual((case['revision'], len(self.store.detail(case['id'])['events'])), (2, 2))

    def test_assessed_incident_is_never_reset_by_streamed_events(self):
        connection = self.aws()
        self.trail_file('one.json.gz', [CLOUDTRAIL['Records'][1]])
        self.service.sync(connection['id'])
        case = self.store.list_cases()[0]
        self.store.assess(case['id'], case['version'], 'Analyst', 'threat', 'Anonymous read.')
        self.trail_file('two.json.gz', [CLOUDTRAIL['Records'][2]])
        result = self.service.sync(connection['id'])
        self.assertEqual((result['created'], result['updated']), (1, 0))
        self.assertEqual(self.store.detail(case['id'])['case']['assessment'], 'threat')

    def test_incident_window_starts_a_new_incident(self):
        connection = self.aws(incident_window_hours=1)
        self.trail_file('one.json.gz', [CLOUDTRAIL['Records'][1]])
        self.service.sync(connection['id'])
        later = datetime.now(timezone.utc) + timedelta(hours=2)
        with mock.patch('cloud_threat.workflow.store.datetime') as clock:
            clock.now.return_value = later
            clock.fromisoformat = datetime.fromisoformat
            self.trail_file('two.json.gz', [CLOUDTRAIL['Records'][2]])
            result = self.service.sync(connection['id'])
        self.assertEqual(result['created'], 1)

    def test_incident_window_follows_the_latest_activity(self):
        connection = self.aws(incident_window_hours=1)
        start = datetime.now(timezone.utc)
        records = [*CLOUDTRAIL['Records'][1:3], dict(CLOUDTRAIL['Records'][2], eventID='later-read-0001')]
        for minutes, record in zip((0, 50, 100), records, strict=True):
            with mock.patch('cloud_threat.workflow.store.datetime') as store_clock,                     mock.patch('cloud_threat.workflow.database.datetime') as clock:
                for fake in (store_clock, clock):
                    fake.now.return_value = start + timedelta(minutes=minutes)
                    fake.fromisoformat = datetime.fromisoformat
                self.trail_file(f'f{minutes}.json.gz', [record])
                self.service.sync(connection['id'])
        cases = self.store.list_cases()
        self.assertEqual([(case['principal'], case['revision']) for case in cases], [('anonymous', 3)])

    def test_storage_failure_leaves_messages_for_retry(self):
        connection = self.aws()
        receipt = self.trail_file('f.json.gz', CLOUDTRAIL['Records'])
        with mock.patch.object(self.store, 'ingest', side_effect=RuntimeError('disk full')):
            with self.assertRaisesRegex(ConnectorError, 'disk full'):
                self.service.sync(connection['id'])
        self.assertNotIn(receipt, self.sqs.deleted)
        self.assertEqual(self.registry.get(connection['id'])['state']['status'], 'error')
        self.assertEqual(self.service.sync(connection['id'])['created'], 4)

    def test_missing_sdk_explains_installation(self):
        connector = AwsS3SqsConnector({'queue_url': QUEUE, 'region': 'us-east-1'})
        with mock.patch('cloud_threat.connectors.base.importlib.import_module', side_effect=ImportError):
            with self.assertRaisesRegex(MissingDependencyError, r'cloud-threat-investigation\[aws\]'):
                connector.check()


class AzureConnectorTests(ConnectorTestCase):
    def test_checkpoint_resumes_after_restart(self):
        connection = self.azure()
        self.hub.publish('0', AZURE)
        first = self.service.sync(connection['id'])
        self.assertEqual((first['payloads'], first['records'], first['created']), (1, 5, 4))
        self.assertEqual(self.registry.get(connection['id'])['state']['cursor'], {'partitions': {'0': 0, '1': None}})
        self.assertEqual(self.service.sync(connection['id'])['payloads'], 0)
        extra = json.loads(json.dumps(AZURE['records'][1])); extra['correlationId'] = 'new-correlation'
        self.hub.publish('1', {'records': [extra]})
        restarted = ConnectorService(self.store, ConnectionRegistry(self.temp.name), {'azure': lambda s: self.hub})
        result = restarted.sync(connection['id'])
        self.assertEqual((result['payloads'], result['updated']), (1, 1))
        self.assertEqual(self.registry.get(connection['id'])['state']['cursor']['partitions']['1'], 0)

    def test_start_latest_skips_existing_events(self):
        self.hub.publish('0', AZURE)
        connection = self.azure(start='latest')
        self.assertEqual(self.service.sync(connection['id'])['payloads'], 0)
        self.hub.publish('0', AZURE)
        self.assertEqual(self.service.sync(connection['id'])['payloads'], 1)

    def test_checkpoint_not_advanced_when_storage_fails(self):
        connection = self.azure()
        self.hub.publish('0', AZURE)
        with mock.patch.object(self.store, 'ingest', side_effect=RuntimeError('locked')):
            with self.assertRaises(ConnectorError):
                self.service.sync(connection['id'])
        self.assertEqual(self.registry.get(connection['id'])['state']['cursor'], {})
        self.assertEqual(self.service.sync(connection['id'])['payloads'], 1)

    def test_malformed_event_is_skipped_and_reported(self):
        connection = self.azure()
        self.hub.partitions['0'].append((0, b'{"records": [{"time": "x"}]}'))
        self.hub.publish('0', AZURE)
        result = self.service.sync(connection['id'])
        self.assertEqual((len(result['rejected']), result['created']), (1, 4))
        self.assertEqual(self.registry.get(connection['id'])['state']['cursor']['partitions']['0'], 1)

    def test_sdk_wrapper_reads_partition_with_exclusive_start(self):
        calls = {}

        class Event:
            def __init__(self, sequence, body):
                self.sequence_number, self._body = sequence, body

            def body_as_str(self, encoding):
                return self._body

        class Consumer:
            def __init__(self, **kwargs):
                calls['init'] = kwargs
                self.closed = threading.Event()

            def receive_batch(self, **kwargs):
                calls['receive'] = kwargs
                kwargs['on_event_batch'](None, [Event(5, '{"records": []}')])
                self.closed.wait(5)

            def close(self):
                self.closed.set()

        sdk = SimpleNamespace(EventHubConsumerClient=Consumer)
        identity = SimpleNamespace(DefaultAzureCredential=lambda: 'credential')
        with mock.patch.object(azure_module, 'require', side_effect=lambda module, *a: sdk if module == 'azure.eventhub' else identity):
            client = azure_module.EventHubClient(azure_module.validate({'namespace': NAMESPACE, 'eventhub': 'hub'}))
            events = client.read('0', 4, 10, 1)
        self.assertEqual(events, [(5, b'{"records": []}')])
        self.assertEqual((calls['receive']['starting_position'], calls['receive']['starting_position_inclusive']), (4, False))
        self.assertEqual(calls['init']['credential'], 'credential')

    def test_connection_string_comes_from_environment(self):
        settings = azure_module.validate({'namespace': NAMESPACE, 'eventhub': 'hub', 'auth': 'connection_string',
                                          'connection_string_env': 'CTI_TEST_EVENTHUB'})
        consumer = mock.MagicMock()
        with mock.patch.object(azure_module, 'require', return_value=SimpleNamespace(EventHubConsumerClient=consumer)):
            client = azure_module.EventHubClient(settings)
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop('CTI_TEST_EVENTHUB', None)
                with self.assertRaisesRegex(ConnectorError, 'CTI_TEST_EVENTHUB'):
                    client._client()
            with mock.patch.dict(os.environ, {'CTI_TEST_EVENTHUB': 'Endpoint=sb://x/;SharedAccessKey=k'}):
                client._client()
        consumer.from_connection_string.assert_called_once()


class GcpConnectorTests(ConnectorTestCase):
    def test_messages_are_acknowledged_after_import(self):
        connection = self.gcp()
        for entry in GCP:
            self.pubsub.publish(json.dumps(entry).encode())
        result = self.service.sync(connection['id'])
        self.assertEqual((result['payloads'], result['records'], result['created']), (4, 4, 3))
        self.assertEqual(len(self.pubsub.acked), 4)

    def test_bad_message_is_not_acknowledged(self):
        connection = self.gcp()
        self.pubsub.publish(b'{"insertId": "x"}')
        self.pubsub.publish(b'   ')
        self.pubsub.publish(json.dumps(GCP[0]).encode())
        result = self.service.sync(connection['id'])
        self.assertEqual(len(result['rejected']), 1)
        self.assertEqual(sorted(self.pubsub.acked), ['a1', 'a2'])

    def test_sdk_wrapper_pull_and_timeout(self):
        class Deadline(Exception):
            pass

        received = SimpleNamespace(received_messages=[SimpleNamespace(ack_id='ack-1', message=SimpleNamespace(message_id='9', data=b'{}'))])
        subscriber = mock.MagicMock()
        subscriber.pull.return_value = received
        pubsub = SimpleNamespace(SubscriberClient=lambda: subscriber)
        exceptions = SimpleNamespace(DeadlineExceeded=Deadline)
        with mock.patch.object(gcp_module, 'require', side_effect=lambda module, *a: pubsub if module.endswith('pubsub_v1') else exceptions):
            client = gcp_module.PubSubClient({'subscription': SUBSCRIPTION})
            self.assertEqual(client.pull(5, 1.0), [{'ack_id': 'ack-1', 'message_id': '9', 'data': b'{}'}])
            subscriber.pull.side_effect = Deadline()
            self.assertEqual(client.pull(5, 1.0), [])
            client.acknowledge(['ack-1'])
        subscriber.acknowledge.assert_called_once_with(request={'subscription': SUBSCRIPTION, 'ack_ids': ['ack-1']})


class RegistryTests(ConnectorTestCase):
    def test_provider_settings_are_validated(self):
        base = {'name': 'x'}
        invalid = [
            {'provider': 'aws', 'settings': {'queue_url': 'https://example.com/q', 'region': 'us-east-1'}},
            {'provider': 'aws', 'settings': {'queue_url': QUEUE, 'region': 'useast'}},
            {'provider': 'aws', 'settings': {'queue_url': QUEUE, 'region': 'us-east-1', 'role_arn': 'role'}},
            {'provider': 'azure', 'settings': {'namespace': 'contoso.example.com', 'eventhub': 'hub'}},
            {'provider': 'azure', 'settings': {'namespace': NAMESPACE, 'eventhub': 'hub', 'auth': 'connection_string'}},
            {'provider': 'gcp', 'settings': {'subscription': 'audit-logs'}},
            {'provider': 'oracle', 'settings': {}},
            {'provider': 'gcp', 'settings': {'subscription': SUBSCRIPTION}, 'interval_minutes': 0},
            {'provider': 'gcp', 'settings': {'subscription': SUBSCRIPTION}, 'adapter_settings': {'unknown': 1}},
            {'provider': 'gcp', 'settings': {'subscription': SUBSCRIPTION}, 'policy': {'tenant': 't'}},
        ]
        for data in invalid:
            with self.assertRaises(ValueError, msg=data):
                validate_connection({**base, **data})
        with self.assertRaises(ValueError):
            validate_connection({'provider': 'gcp', 'settings': {'subscription': SUBSCRIPTION}})

    def test_settings_change_resets_checkpoint_and_lifecycle(self):
        connection = self.azure()
        self.hub.publish('0', AZURE)
        self.service.sync(connection['id'])
        renamed = self.registry.save({**self._definition(connection), 'name': 'Renamed'}, connection['id'])
        self.assertNotEqual(renamed['state']['cursor'], {})
        moved = self.registry.save({**self._definition(connection), 'settings': {'namespace': NAMESPACE, 'eventhub': 'other'}},
                                   connection['id'])
        self.assertEqual(moved['state']['cursor'], {})
        self.assertFalse(self.registry.set_enabled(connection['id'], False)['enabled'])
        self.registry.delete(connection['id'])
        with self.assertRaises(NotFoundError):
            self.registry.get(connection['id'])

    @staticmethod
    def _definition(connection):
        return {key: connection[key] for key in ('name', 'provider', 'settings', 'interval_minutes', 'incident_window_hours',
                                                 'max_items', 'adapter_settings', 'policy', 'enabled')}

    def test_schedule_respects_interval_and_enabled_flag(self):
        aws, gcp = self.aws(interval_minutes=10), self.gcp()
        self.assertEqual(set(self.service.due()), {aws['id'], gcp['id']})
        self.service.sync(aws['id'])
        self.assertEqual(self.service.due(), [gcp['id']])
        later = datetime.now(timezone.utc) + timedelta(minutes=11)
        self.assertIn(aws['id'], self.service.due(later))
        self.registry.set_enabled(gcp['id'], False)
        self.assertNotIn(gcp['id'], self.service.due(later))


    def test_interrupted_sync_is_marked_for_retry_on_start(self):
        aws, gcp = self.aws(), self.gcp()
        self.registry.update_state(aws['id'], status='running', last_message='Earlier result')
        self.service.sync(gcp['id'])
        self.service.start(poll_seconds=3600)
        try:
            state = self.registry.get(aws['id'])['state']
            self.assertEqual(state['status'], 'error')
            self.assertIn('interrupted', state['last_error'])
            self.assertEqual(self.registry.get(gcp['id'])['state']['status'], 'ok')
        finally:
            self.service.stop()
        self.trail_file('f.json.gz', CLOUDTRAIL['Records'][:1])
        self.assertEqual(self.service.sync(aws['id'])['created'], 1)
        self.assertEqual(self.registry.get(aws['id'])['state']['status'], 'ok')

    def test_slow_connection_does_not_delay_others(self):
        aws, gcp = self.aws(), self.gcp()
        self.pubsub.publish(json.dumps(GCP[0]).encode())
        entered, release = threading.Event(), threading.Event()
        receive = self.sqs.receive
        receives = []

        def slow_receive(max_messages, wait_seconds):
            receives.append(max_messages)
            entered.set()
            release.wait(10)
            return receive(max_messages, wait_seconds)

        self.sqs.receive = slow_receive
        self.service.start(poll_seconds=3600)
        try:
            self.service.run_due()
            self.assertTrue(entered.wait(5))
            deadline = datetime.now() + timedelta(seconds=5)
            while self.registry.get(gcp['id'])['state']['status'] != 'ok' and datetime.now() < deadline:
                threading.Event().wait(0.02)
            self.assertEqual(self.registry.get(gcp['id'])['state']['status'], 'ok')
            self.assertEqual(self.registry.get(aws['id'])['state']['status'], 'running')
            with mock.patch.object(self.service, 'due', return_value=[aws['id']]):
                self.service.run_due()  # AWS is still syncing: it must not be started twice
            self.assertEqual(len(receives), 1)
            self.assertEqual(len(self.service._running), 1)
        finally:
            release.set()
            self.service.stop()


class ConnectionApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.pubsub = FakePubSub()
        self.server = make_application(self.temp.name, 0, client_factories={'gcp': lambda settings: self.pubsub})
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f'http://127.0.0.1:{self.server.server_port}'
        html = urlopen(self.base).read().decode()
        self.token = html.split('name="workspace-token" content="')[1].split('"')[0]

    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join(); self.temp.cleanup()

    def post(self, route, data=None):
        request = Request(self.base + route, data=json.dumps({'actor': 'Analyst', **(data or {})}).encode(),
                          headers={'Content-Type': 'application/json', 'X-Workspace-Token': self.token})
        return json.load(urlopen(request))

    def test_connection_lifecycle_over_http(self):
        created = self.post('/api/connections', {'connection': {
            'name': 'GCP audit', 'provider': 'gcp', 'settings': {'subscription': SUBSCRIPTION},
            'adapter_settings': json.loads((SAMPLES / 'gcp_settings.json').read_text())}})
        listing = json.load(urlopen(self.base + '/api/connections'))
        self.assertEqual([c['id'] for c in listing['connections']], [created['id']])
        self.assertEqual(set(listing['sdk']), {'aws', 'azure', 'gcp'})
        self.assertIn('Connected', self.post(f"/api/connections/{created['id']}/test")['message'])
        for entry in GCP:
            self.pubsub.publish(json.dumps(entry).encode())
        self.assertEqual(self.post(f"/api/connections/{created['id']}/sync")['created'], 3)
        self.assertEqual(len(json.load(urlopen(self.base + '/api/workspace'))['cases']), 3)
        self.assertFalse(self.post(f"/api/connections/{created['id']}/disable")['enabled'])
        self.post(f"/api/connections/{created['id']}/delete")
        with self.assertRaises(HTTPError) as caught:
            self.post(f"/api/connections/{created['id']}/sync")
        self.assertEqual(caught.exception.code, 404)

    def test_invalid_connection_is_rejected(self):
        with self.assertRaises(HTTPError) as caught:
            self.post('/api/connections', {'connection': {'name': 'x', 'provider': 'gcp', 'settings': {'subscription': 'bad'}}})
        self.assertEqual(caught.exception.code, 422)
        self.assertIn('subscription path', json.load(caught.exception)['error'])

    def test_connector_failure_returns_message(self):
        self.server.connections.client_factories['gcp'] = lambda settings: (_ for _ in ()).throw(ConnectorError('Permission denied on subscription.'))
        created = self.post('/api/connections', {'connection': {'name': 'g', 'provider': 'gcp', 'settings': {'subscription': SUBSCRIPTION}}})
        with self.assertRaises(HTTPError) as caught:
            self.post(f"/api/connections/{created['id']}/test")
        self.assertEqual(caught.exception.code, 502)
        self.assertIn('Permission denied', json.load(caught.exception)['error'])


@unittest.skipUnless(importlib.util.find_spec('boto3') and importlib.util.find_spec('moto'), 'boto3 and moto are not installed')
class AwsMotoTests(ConnectorTestCase):
    """Runs the real boto3 client against moto's in-memory S3 and SQS."""

    def test_real_boto3_client_end_to_end(self):
        import boto3
        from moto import mock_aws
        with mock.patch.dict(os.environ, {'AWS_ACCESS_KEY_ID': 'testing', 'AWS_SECRET_ACCESS_KEY': 'testing',
                                          'AWS_DEFAULT_REGION': 'us-east-1'}), mock_aws():
            s3, sqs = boto3.client('s3', region_name='us-east-1'), boto3.client('sqs', region_name='us-east-1')
            s3.create_bucket(Bucket='trail-bucket')
            queue_url = sqs.create_queue(QueueName='cloudtrail-events')['QueueUrl']
            key = 'AWSLogs/111122223333/CloudTrail/us-east-1/2026/10/31/trail.json.gz'
            s3.put_object(Bucket='trail-bucket', Key=key, Body=gzip.compress(json.dumps(CLOUDTRAIL).encode()))
            sqs.send_message(QueueUrl=queue_url, MessageBody=s3_message('trail-bucket', key))
            service = ConnectorService(self.store, self.registry)
            connection = self.registry.save({'name': 'moto', 'provider': 'aws',
                                             'settings': {'queue_url': queue_url, 'region': 'us-east-1'},
                                             'adapter_settings': json.loads((SAMPLES / 'cloudtrail_settings.json').read_text())})
            self.assertIn('Connected', service.test(connection['id']))
            self.assertEqual(service.sync(connection['id'])['created'], 4)
            remaining = sqs.receive_message(QueueUrl=queue_url, WaitTimeSeconds=0).get('Messages', [])
            self.assertEqual(remaining, [])


if __name__ == '__main__':
    unittest.main()
