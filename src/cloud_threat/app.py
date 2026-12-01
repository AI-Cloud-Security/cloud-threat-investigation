"""Start the persistent local investigation workspace."""
import argparse
import logging
import os
import webbrowser
from pathlib import Path

from cloud_threat.ai import AssistantConfig
from cloud_threat.ai.assistant import DEFAULT_MODEL, DEFAULT_OPENAI_MODEL, PROVIDERS
from cloud_threat.web.application import make_application


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workspace', type=Path, default=Path.cwd() / 'workspace',
                        help='Persistent database and local signing identity directory')
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--no-browser', action='store_true')
    parser.add_argument('--host', default='127.0.0.1',
                        help='Bind address. Keep the loopback default unless running inside a container.')
    parser.add_argument('--allowed-host', action='append', default=[], metavar='HOST:PORT',
                        help='Additional Host header value to accept, e.g. localhost:9000 for a remapped container port')
    parser.add_argument('--no-connectors', action='store_true',
                        help='Do not run scheduled syncs for live cloud connections')
    parser.add_argument('--ai-assistant', action='store_true',
                        help='Enable AI triage summaries with Claude or ChatGPT. Incident data is sent to the selected '
                             'provider (also enabled by CTI_AI_ASSISTANT=1). Requires the [ai] extra and credentials.')
    parser.add_argument('--ai-provider', choices=sorted(PROVIDERS), default=os.environ.get('CTI_AI_PROVIDER', 'claude'),
                        help='Provider selected by default in the UI: claude or openai (analysts can switch per summary)')
    parser.add_argument('--ai-model', default=os.environ.get('CTI_AI_MODEL', DEFAULT_MODEL),
                        help=f'Claude model for AI summaries (default {DEFAULT_MODEL})')
    parser.add_argument('--openai-model', default=os.environ.get('CTI_OPENAI_MODEL', DEFAULT_OPENAI_MODEL),
                        help=f'ChatGPT (OpenAI) model for AI summaries (default {DEFAULT_OPENAI_MODEL})')
    parser.add_argument('--ai-no-redaction', action='store_true',
                        help='Send identifiers (tenant, principal, resource, account IDs, IP and email addresses) '
                             'unmasked. By default they are replaced with placeholders.')
    args = parser.parse_args()
    if args.ai_provider not in PROVIDERS:
        parser.error('CTI_AI_PROVIDER must be claude or openai')
    ai = AssistantConfig(enabled=args.ai_assistant or os.environ.get('CTI_AI_ASSISTANT') == '1',
                         provider=args.ai_provider, model=args.ai_model, openai_model=args.openai_model,
                         redact=not (args.ai_no_redaction or os.environ.get('CTI_AI_REDACTION') == '0'))
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(name)s: %(message)s')
    try:
        server = make_application(args.workspace, args.port, args.host, tuple(args.allowed_host), ai=ai)
        if args.host not in ('127.0.0.1', 'localhost', '::1'):
            print(f'WARNING: listening on {args.host}. Publish the port to loopback only '
                  '(e.g. docker run -p 127.0.0.1:8765:8765). This is a single-user workspace without login.', flush=True)
    except (ValueError, OSError) as error:
        parser.exit(1, f'Workspace startup failed: {error}\n')
    url = f'http://127.0.0.1:{server.server_port}'
    print(f'Workspace: {args.workspace.resolve()}', flush=True)
    print(f'Open {url} (Ctrl+C to stop)', flush=True)
    print('Import records or add a live cloud connection in the browser to begin.', flush=True)
    if ai.enabled:
        print(f'AI triage summaries are ON: Claude ({ai.model}) and ChatGPT ({ai.openai_model}), default '
              f'{PROVIDERS[ai.provider].label}; identifiers {"masked" if ai.redact else "NOT masked"}. Incident data is '
              'sent to the selected provider only when an analyst requests a summary.', flush=True)
    if not args.no_connectors:
        server.connections.start()
    if not args.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print('\nInvestigation service stopped. Your cases remain in the workspace.')
    finally:
        server.connections.stop()
        server.server_close()


if __name__ == '__main__':
    main()
