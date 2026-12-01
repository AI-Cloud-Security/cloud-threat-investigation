"""Persistent connection settings and checkpoints.

Stored in ``connections.sqlite3`` beside the investigation database. Settings
never contain secrets: credentials come from the provider's standard sources
(AWS profiles or roles, Microsoft Entra ID, Google application default
credentials) or from a named environment variable.
"""
import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from cloud_threat.adapters import load_config
from cloud_threat.core.validation import validate_policy
from cloud_threat.workflow.store import NotFoundError

from . import aws, azure, gcp

VALIDATORS = {'aws': aws.validate, 'azure': azure.validate, 'gcp': gcp.validate}
PROVIDER_NAMES = {'aws': 'AWS CloudTrail (S3 + SQS)', 'azure': 'Azure Monitor (Event Hubs)', 'gcp': 'Google Cloud Audit Logs (Pub/Sub)'}
EMPTY_STATE = {'cursor': {}, 'last_run_at': None, 'last_success_at': None, 'status': 'never', 'last_error': '',
               'last_message': '', 'runs': 0, 'payloads_received': 0, 'payloads_rejected': 0, 'records_imported': 0,
               'cases_created': 0, 'cases_updated': 0}

INTERRUPTED = ('The previous sync was interrupted before it finished, for example because the service stopped. '
               'Nothing was acknowledged, so the data will be read again on the next sync.')



def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _integer(value: Any, name: str, low: int, high: int, default: int) -> int:
    if value in (None, ''):
        return default
    try:
        number = int(value)
    except (TypeError, ValueError) as error:
        raise ValueError(f'{name} must be a whole number.') from error
    if not low <= number <= high:
        raise ValueError(f'{name} must be between {low} and {high}.')
    return number


def validate_connection(data: dict[str, Any]) -> dict[str, Any]:
    """Return a normalized connection definition or raise ValueError with guidance."""
    if not isinstance(data, dict):
        raise ValueError('Connection settings must be an object.')
    provider = data.get('provider')
    if provider not in VALIDATORS:
        raise ValueError('Select a provider: AWS, Azure or Google Cloud.')
    name = str(data.get('name', '')).strip()
    if not name or len(name) > 80:
        raise ValueError('Enter a connection name (maximum 80 characters).')
    settings = data.get('settings')
    if not isinstance(settings, dict):
        raise ValueError('Provider settings are required.')
    adapter_settings = data.get('adapter_settings') or None
    load_config(adapter_settings)
    policy = data.get('policy') or None
    if policy is not None:
        validate_policy(policy)
    return {
        'name': name, 'provider': provider, 'enabled': bool(data.get('enabled', True)),
        'settings': VALIDATORS[provider](settings),
        'interval_minutes': _integer(data.get('interval_minutes'), 'Sync interval', 1, 1440, 5),
        'incident_window_hours': _integer(data.get('incident_window_hours'), 'Incident window', 1, 720, 24),
        'max_items': _integer(data.get('max_items'), 'Batch size', 1, 1000, 100),
        'adapter_settings': adapter_settings, 'policy': policy,
    }


class ConnectionRegistry:
    def __init__(self, workspace: str | Path):
        self.path = Path(workspace).resolve() / 'connections.sqlite3'
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS connections(
                    id TEXT PRIMARY KEY, definition TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS connection_state(
                    connection_id TEXT PRIMARY KEY REFERENCES connections(id) ON DELETE CASCADE, state TEXT NOT NULL);
            ''')

    @contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, timeout=15)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA foreign_keys=ON')
        try:
            db.execute('BEGIN IMMEDIATE')
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def list(self) -> list[dict[str, Any]]:
        with self._db() as db:
            rows = db.execute('''SELECT c.*, s.state FROM connections c LEFT JOIN connection_state s
                                 ON s.connection_id = c.id ORDER BY c.created_at''').fetchall()
        return [self._row(row) for row in rows]

    def get(self, connection_id: str) -> dict[str, Any]:
        with self._db() as db:
            row = db.execute('''SELECT c.*, s.state FROM connections c LEFT JOIN connection_state s
                                ON s.connection_id = c.id WHERE c.id=?''', (connection_id,)).fetchone()
        if row is None:
            raise NotFoundError('Connection not found.')
        return self._row(row)

    @staticmethod
    def _row(row: sqlite3.Row) -> dict[str, Any]:
        definition = json.loads(row['definition'])
        state = {**EMPTY_STATE, **(json.loads(row['state']) if row['state'] else {})}
        return {'id': row['id'], **definition, 'provider_name': PROVIDER_NAMES[definition['provider']],
                'created_at': row['created_at'], 'updated_at': row['updated_at'], 'state': state}

    def save(self, data: dict[str, Any], connection_id: str | None = None) -> dict[str, Any]:
        definition = validate_connection(data)
        timestamp = now()
        with self._db() as db:
            if connection_id:
                current = db.execute('SELECT definition FROM connections WHERE id=?', (connection_id,)).fetchone()
                if current is None:
                    raise NotFoundError('Connection not found.')
                previous = json.loads(current['definition'])
                db.execute('UPDATE connections SET definition=?, updated_at=? WHERE id=?',
                           (json.dumps(definition), timestamp, connection_id))
                if previous['provider'] != definition['provider'] or previous['settings'] != definition['settings']:
                    db.execute('DELETE FROM connection_state WHERE connection_id=?', (connection_id,))
            else:
                connection_id = str(uuid.uuid4())
                db.execute('INSERT INTO connections VALUES(?,?,?,?)', (connection_id, json.dumps(definition), timestamp, timestamp))
        return self.get(connection_id)

    def set_enabled(self, connection_id: str, enabled: bool) -> dict[str, Any]:
        current = self.get(connection_id)
        fields = {key: current[key] for key in ('name', 'provider', 'settings', 'interval_minutes', 'incident_window_hours',
                                                'max_items', 'adapter_settings', 'policy')}
        return self.save({**fields, 'enabled': enabled}, connection_id)

    def delete(self, connection_id: str) -> None:
        with self._db() as db:
            if db.execute('DELETE FROM connections WHERE id=?', (connection_id,)).rowcount == 0:
                raise NotFoundError('Connection not found.')

    def recover_interrupted(self) -> tuple[str, ...]:
        """Mark syncs left in the running state by a stopped process as failed.

        Nothing was acknowledged for an interrupted sync, so the provider
        redelivers its data on the next run and re-imported events are idempotent.
        """
        recovered = []
        with self._db() as db:
            for row in db.execute('SELECT connection_id, state FROM connection_state').fetchall():
                state = json.loads(row['state'])
                if state.get('status') == 'running':
                    state.update(status='error', last_error=INTERRUPTED)
                    db.execute('UPDATE connection_state SET state=? WHERE connection_id=?',
                               (json.dumps(state), row['connection_id']))
                    recovered.append(row['connection_id'])
        return tuple(recovered)

    def update_state(self, connection_id: str, **changes: Any) -> dict[str, Any]:
        with self._db() as db:
            row = db.execute('SELECT state FROM connection_state WHERE connection_id=?', (connection_id,)).fetchone()
            state = {**EMPTY_STATE, **(json.loads(row['state']) if row else {})}
            for key, value in changes.items():
                if key.startswith('add_'):
                    state[key[4:]] = state.get(key[4:], 0) + value
                else:
                    state[key] = value
            db.execute('INSERT INTO connection_state VALUES(?,?) ON CONFLICT(connection_id) DO UPDATE SET state=excluded.state',
                       (connection_id, json.dumps(state)))
        return state
