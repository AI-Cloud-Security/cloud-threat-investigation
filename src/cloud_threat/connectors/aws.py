"""AWS CloudTrail via S3 object notifications delivered to Amazon SQS.

Supported notification shapes on the queue:

* S3 event notifications (``Records[].s3``), sent directly or through SNS
* CloudTrail's own SNS notification (``s3Bucket`` / ``s3ObjectKey``)
* Amazon EventBridge "Object Created" events (``detail.bucket`` / ``detail.object``)

Each referenced CloudTrail log file (``.json.gz`` or ``.json``) becomes one
payload. Digest files and S3 test events are acknowledged without import. A
message is deleted from the queue only after every file it references has
been stored, so failures are retried by SQS (configure a dead-letter queue).
"""
import gzip
import io
import json
import re
from typing import Any
from urllib.parse import unquote_plus

from .base import MAX_PAYLOAD_BYTES, Connector, ConnectorError, Payload, PullResult, bounded, require

QUEUE_URL = re.compile(r'^https://sqs\.[a-z0-9-]+\.amazonaws\.com(\.cn)?/\d{12}/[A-Za-z0-9_-]{1,80}(\.fifo)?$')
REGION = re.compile(r'^[a-z]{2}(-gov)?-[a-z]+-\d$')
ROLE_ARN = re.compile(r'^arn:aws[a-z-]*:iam::\d{12}:role/[\w+=,.@/-]{1,128}$')


def validate(settings: dict[str, Any]) -> dict[str, Any]:
    queue_url = str(settings.get('queue_url', '')).strip()
    region = str(settings.get('region', '')).strip()
    if not QUEUE_URL.match(queue_url):
        raise ValueError('Enter the SQS queue URL, e.g. https://sqs.us-east-1.amazonaws.com/111122223333/cloudtrail-events.')
    if not REGION.match(region):
        raise ValueError('Enter the AWS region of the queue, e.g. us-east-1.')
    role_arn = str(settings.get('role_arn') or '').strip()
    if role_arn and not ROLE_ARN.match(role_arn):
        raise ValueError('The role ARN must look like arn:aws:iam::111122223333:role/RoleName.')
    profile = str(settings.get('profile') or '').strip()
    if len(profile) > 128:
        raise ValueError('The AWS profile name is too long.')
    external_id = str(settings.get('external_id') or '').strip()
    return {'queue_url': queue_url, 'region': region, 'profile': profile, 'role_arn': role_arn,
            'external_id': external_id[:1224]}


class Boto3Client:
    """Thin wrapper over boto3 so the connector logic can be tested without AWS."""

    def __init__(self, settings: dict[str, Any]):
        boto3 = require('boto3', 'aws', 'boto3')
        session = boto3.Session(profile_name=settings.get('profile') or None, region_name=settings['region'])
        if settings.get('role_arn'):
            request = {'RoleArn': settings['role_arn'], 'RoleSessionName': 'cloud-threat-investigation'}
            if settings.get('external_id'):
                request['ExternalId'] = settings['external_id']
            credentials = session.client('sts').assume_role(**request)['Credentials']
            session = boto3.Session(aws_access_key_id=credentials['AccessKeyId'],
                                    aws_secret_access_key=credentials['SecretAccessKey'],
                                    aws_session_token=credentials['SessionToken'], region_name=settings['region'])
        self.queue_url = settings['queue_url']
        self.sqs = session.client('sqs')
        self.s3 = session.client('s3')

    def receive(self, max_messages: int, wait_seconds: int) -> list[dict[str, str]]:
        response = self.sqs.receive_message(QueueUrl=self.queue_url, MaxNumberOfMessages=max(1, min(10, max_messages)),
                                            WaitTimeSeconds=wait_seconds)
        return [{'id': item['MessageId'], 'receipt': item['ReceiptHandle'], 'body': item['Body']}
                for item in response.get('Messages', [])]

    def get_object(self, bucket: str, key: str) -> bytes:
        return self.s3.get_object(Bucket=bucket, Key=key)['Body'].read()

    def delete(self, receipts: list[str]) -> None:
        for start in range(0, len(receipts), 10):
            entries = [{'Id': str(index), 'ReceiptHandle': receipt}
                       for index, receipt in enumerate(receipts[start:start + 10])]
            result = self.sqs.delete_message_batch(QueueUrl=self.queue_url, Entries=entries)
            if result.get('Failed'):
                raise ConnectorError(f"SQS rejected {len(result['Failed'])} message deletions.")

    def check(self) -> dict[str, str]:
        return self.sqs.get_queue_attributes(QueueUrl=self.queue_url, AttributeNames=['ApproximateNumberOfMessages'])['Attributes']


def object_references(body: str) -> list[tuple[str, str]] | None:
    """Return (bucket, key) pairs from a queue message, or None for messages to skip."""
    try:
        message = json.loads(body)
    except json.JSONDecodeError as error:
        raise ConnectorError('A queue message is not JSON. Point the queue at S3 or CloudTrail notifications.') from error
    if isinstance(message, dict) and message.get('Type') == 'Notification' and isinstance(message.get('Message'), str):
        return object_references(message['Message'])
    if not isinstance(message, dict) or message.get('Event') == 's3:TestEvent':
        return None
    if isinstance(message.get('Records'), list):
        refs = [(record['s3']['bucket']['name'], unquote_plus(record['s3']['object']['key']))
                for record in message['Records'] if isinstance(record, dict) and isinstance(record.get('s3'), dict)]
        return refs or None
    if isinstance(message.get('s3ObjectKey'), list) and message.get('s3Bucket'):
        return [(message['s3Bucket'], key) for key in message['s3ObjectKey']]
    detail = message.get('detail')
    if isinstance(detail, dict) and isinstance(detail.get('bucket'), dict) and isinstance(detail.get('object'), dict):
        return [(detail['bucket']['name'], detail['object']['key'])]
    return None


def inflate(content: bytes, source_ref: str) -> bytes:
    """Decompress gzip data without reading more than the payload limit."""
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(content)) as stream:
            return stream.read(MAX_PAYLOAD_BYTES + 1)
    except (OSError, EOFError) as error:
        raise ConnectorError(f'{source_ref} is not a valid gzip file.') from error


def is_log_file(key: str) -> bool:
    return '/CloudTrail-Digest/' not in key and (key.endswith('.json.gz') or key.endswith('.json'))


class AwsS3SqsConnector(Connector):
    provider = 'aws'
    source_format = 'cloudtrail'

    def create_client(self) -> Any:
        return Boto3Client(self.settings)

    def describe(self) -> str:
        return self.settings['queue_url']

    def receive_batch(self, max_items: int) -> list[dict[str, str]]:
        """Receive up to ``max_items`` messages; SQS returns at most 10 per call."""
        messages: dict[str, dict[str, str]] = {}
        wait_seconds = 1
        while len(messages) < max_items:
            batch = self.client.receive(min(10, max_items - len(messages)), wait_seconds=wait_seconds)
            new = [message for message in batch if message['id'] not in messages]
            if not new:
                break
            messages.update((message['id'], message) for message in new)
            wait_seconds = 0
        return list(messages.values())

    def read_message(self, message: dict[str, str]) -> list[Payload] | None:
        """Payloads for one queue message, or None when it references no log files."""
        files = [(bucket, key) for bucket, key in object_references(message['body']) or [] if is_log_file(key)]
        if not files:
            return None
        payloads = []
        for bucket, key in files:
            source_ref = f's3://{bucket}/{key}'
            try:
                content = bounded(self.client.get_object(bucket, key), source_ref)
            except ConnectorError:
                raise
            except Exception as error:
                raise ConnectorError(f'{source_ref} could not be read: {str(error) or type(error).__name__}') from error
            if content[:2] == b'\x1f\x8b':
                content = bounded(inflate(content, source_ref), source_ref)
            payloads.append(Payload(content=content, ack_token=message['receipt'], source_ref=source_ref))
        return payloads

    def pull(self, cursor: dict[str, Any], max_items: int) -> PullResult:
        result = PullResult(cursor=dict(cursor))
        for message in self.receive_batch(max_items):
            try:
                payloads = self.read_message(message)
            except (ConnectorError, KeyError, TypeError, ValueError) as error:
                # Leave the message on the queue for retry or its dead-letter queue;
                # one unreadable message must not block the rest of the batch.
                result.rejected.append((message['receipt'], f"Message {message['id']}: {error}"))
                continue
            if payloads is None:
                result.skipped.append(message['receipt'])
            else:
                result.payloads.extend(payloads)
        return result

    def acknowledge(self, tokens: list[Any]) -> None:
        if tokens:
            self.client.delete(list(dict.fromkeys(tokens)))

    def check(self) -> str:
        attributes = self.client.check()
        return f"Connected to the queue. Approximately {attributes.get('ApproximateNumberOfMessages', '0')} messages waiting."
