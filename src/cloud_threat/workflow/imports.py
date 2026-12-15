"""Bounded imports of normalized JSONL, JSON and CSV security records."""
import csv
import io
from collections import defaultdict
from typing import Any

from cloud_threat.adapters import SUPPORTED_FORMATS, convert_to_jsonl, load_config
from cloud_threat.core.canonical import canonical
from cloud_threat.core.validation import normalize, parse_record, validate_policy

MAX_UPLOAD_BYTES = 16 * 1024 * 1024
MAX_RECORDS = 10000
FIELDS = ('tenant', 'event_id', 'timestamp', 'principal', 'resource', 'action',
          'public_access', 'unusual_region', 'large_read')


class ImportValidationError(ValueError):
    """A collection of import errors, kept together for actionable feedback."""

    def __init__(self, errors: list[str]):
        self.errors = errors
        message = 'Import validation failed:\n' + '\n'.join(f'- {error}' for error in errors)
        super().__init__(message)


def read_records(content: bytes, format_name: str, adapter_settings: dict[str, Any] | None = None) -> list[bytes]:
    """Validate all records before any incident is committed.

    Provider formats (``cloudtrail``, ``azure``, ``gcp``, ``ocsf``) are converted to normalized
    JSONL first; each record then carries its original provider event.
    """
    if not content or len(content) > MAX_UPLOAD_BYTES:
        raise ValueError('The import file must be between 1 byte and 16 MiB.')
    if format_name in SUPPORTED_FORMATS:
        content = convert_to_jsonl(content, format_name, load_config(adapter_settings))
        format_name = 'jsonl'
    elif adapter_settings is not None:
        raise ValueError('Adapter settings apply only to provider log imports (AWS CloudTrail, Azure, Google Cloud or OCSF).')
    try:
        text = content.decode('utf-8-sig')
        if format_name == 'jsonl':
            records = []
            for line_number, line in enumerate(text.split('\n'), start=1):
                if line.strip():
                    records.append((line_number, line.removesuffix('\r').encode('utf8')))
        elif format_name == 'json':
            container = parse_record(content, max_bytes=MAX_UPLOAD_BYTES)
            values = container.get('events')
            if not isinstance(values, list):
                raise ValueError('JSON imports require an object with an "events" array.')
            records = [(index, canonical(value)) for index, value in enumerate(values, start=1)]
        elif format_name == 'csv':
            reader = csv.DictReader(io.StringIO(text, newline=''))
            if reader.fieldnames is None or len(set(reader.fieldnames)) != len(reader.fieldnames):
                raise ImportValidationError(['CSV column headers must be unique.'])
            if not set(FIELDS).issubset(reader.fieldnames):
                raise ImportValidationError(['CSV file is missing required columns. Download the CSV template for the expected format.'])
            records = []
            csv_errors = []
            for index, row in enumerate(reader, start=2):
                if index > MAX_RECORDS + 1:
                    raise ImportValidationError(['The import exceeds the limit of 10,000 records.'])
                if None in row or any(row.get(field) is None for field in FIELDS):
                    csv_errors.append(f'CSV row {index} has an unexpected number of columns.')
                    continue
                valid = True
                for field in FIELDS[-3:]:
                    if row[field] not in ('0', '1'):
                        csv_errors.append(f'CSV row {index}: {field} must be 0 or 1.')
                        valid = False
                    else:
                        row[field] = int(row[field])
                if valid:
                    records.append((index, canonical(row)))
            if csv_errors:
                raise ImportValidationError(csv_errors)
        else:
            raise ValueError('Unsupported format. Supported formats: jsonl, csv, json, cloudtrail, azure, gcp and ocsf.')
    except (UnicodeError, csv.Error) as error:
        raise ValueError('The file must be UTF-8 text in the selected format.') from error

    if not 1 <= len(records) <= MAX_RECORDS:
        raise ValueError('An import must contain between 1 and 10,000 records.')

    errors = []
    valid_records = []
    for index, record in records:
        try:
            normalize(record)
            valid_records.append(record)
        except (ValueError, TypeError) as error:
            location = f'CSV row {index}' if format_name == 'csv' else f'Record {index}'
            errors.append(f'{location}: {error}')
    if errors:
        raise ImportValidationError(errors)
    return valid_records


def group_records(records: list[bytes]) -> dict[tuple[str, str, str], list[bytes]]:
    """Use explicit tenant, principal and resource incident boundaries."""
    groups: dict[tuple[str, str, str], list[bytes]] = defaultdict(list)
    identities: dict[tuple[str, str], bytes] = {}
    for record in records:
        event = normalize(record)
        identity = (event['tenant'], event['event_id'])
        if identity in identities:
            if identities[identity] != record:
                raise ValueError('The import contains the same event ID with different content.')
            continue
        identities[identity] = record
        groups[(event['tenant'], event['principal'], event['resource'])].append(record)
    return dict(groups)


def policy_for(tenant: str, policy: dict[str, Any] | None) -> dict[str, Any]:
    """Default to no response permissions when no policy is supplied."""
    if policy is None:
        return {'tenant': tenant, 'version': 'no-capabilities-v1', 'edges': []}
    validate_policy(policy)
    if policy['tenant'] != tenant:
        raise ValueError('The permission policy tenant does not match the tenant of the imported records.')
    return policy
