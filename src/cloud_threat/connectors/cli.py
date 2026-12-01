"""List and run live cloud connections without the browser.

Examples:
    python run.py connections list
    python run.py connections sync                 # every enabled connection
    python run.py connections sync --id <connection-id>
    python run.py connections test --id <connection-id>

Use ``sync`` from cron, Task Scheduler or a CI job when the workspace UI is not running.
"""
import argparse
import json
import sys
from pathlib import Path

from cloud_threat.workflow.store import InvestigationStore
from .base import ConnectorError
from .registry import ConnectionRegistry
from .service import ConnectorService


def main() -> None:
    parser = argparse.ArgumentParser(prog='connections', description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('command', choices=('list', 'sync', 'test'))
    parser.add_argument('--id', help='Connection ID (default for sync: every enabled connection)')
    parser.add_argument('--workspace', type=Path, default=Path.cwd() / 'workspace')
    args = parser.parse_args()
    try:
        registry = ConnectionRegistry(args.workspace)
        if args.command == 'list':
            rows = [{'id': c['id'], 'name': c['name'], 'provider': c['provider'], 'enabled': c['enabled'],
                     'status': c['state']['status'], 'last_run_at': c['state']['last_run_at'],
                     'last_message': c['state']['last_message'] or c['state']['last_error']} for c in registry.list()]
            print(json.dumps(rows, indent=2))
            return
        service = ConnectorService(InvestigationStore(args.workspace), registry)
        if args.command == 'test':
            if not args.id:
                parser.error('test requires --id')
            print(service.test(args.id))
            return
        ids = [args.id] if args.id else [c['id'] for c in registry.list() if c['enabled']]
        failures = 0
        for connection_id in ids:
            try:
                result = service.sync(connection_id)
                print(json.dumps({key: result[key] for key in ('connection_id', 'payloads', 'records', 'created', 'updated', 'rejected')}))
            except (ConnectorError, ValueError) as error:
                failures += 1
                print(json.dumps({'connection_id': connection_id, 'error': str(error)}), file=sys.stderr)
        if failures:
            raise SystemExit(1)
    except (ConnectorError, ValueError, OSError) as error:
        parser.exit(1, f'Connections command failed: {error}\n')


if __name__ == '__main__':
    main()
