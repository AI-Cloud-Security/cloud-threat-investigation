"""Live connections to cloud log sources.

* AWS: CloudTrail files announced through S3 notifications on Amazon SQS
* Azure: Azure Monitor resource logs streamed to Azure Event Hubs
* Google Cloud: Cloud Audit Logs routed through a log sink to Cloud Pub/Sub

Provider SDKs are optional extras: ``pip install cloud-threat-investigation[aws,azure,gcp]``.
"""
from .base import Connector, ConnectorError, MissingDependencyError, Payload, PullResult
from .registry import ConnectionRegistry, validate_connection
from .service import ConnectorService, SyncInProgress

__all__ = ['Connector', 'ConnectorError', 'MissingDependencyError', 'Payload', 'PullResult', 'ConnectionRegistry',
           'validate_connection', 'ConnectorService', 'SyncInProgress']
