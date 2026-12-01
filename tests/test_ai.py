"""AI triage assistant against a fake Claude client: masking, safety, validation and audit."""
import json
import re
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from cloud_threat.ai import (AssistantConfig, AssistantError, AssistantUnavailable, Redactor, TriageAssistant,
                             build_incident_payload)
from cloud_threat.ai.assistant import FALLBACK_BETA, MAX_EVENTS, SYSTEM_PROMPT
from cloud_threat.web.application import make_application
from cloud_threat.workflow.store import InvestigationStore

PRINCIPAL = 'arn:aws:iam::111122223333:user/alice'
RESOURCE = 'finance-reports'


def record(event_id, hour=9, action='GetObject', source_ip='203.0.113.7'):
    return json.dumps({'tenant': 'acme-prod', 'event_id': event_id, 'timestamp': f'2026-11-01T{hour:02d}:00:00Z',
                       'principal': PRINCIPAL, 'resource': RESOURCE, 'action': action, 'public_access': 1,
                       'unusual_region': 1, 'large_read': 0, 'source_ip': source_ip,
                       'contact': 'alice@example.com'})


def reply(**overrides):
    body = {'summary': 'PRINCIPAL_1 read RESOURCE_1 from IP_1.', 'suggested_conclusion': 'threat',
            'confidence': 'medium',
            'suspicious_points': [{'point': 'Public bucket read from IP_1', 'event_ids': ['evt-1', 'invented-id']}],
            'benign_points': [], 'next_checks': ['Confirm whether ACCOUNT_1 owns IP_1.'],
            'draft_rationale': 'PRINCIPAL_1 accessed RESOURCE_1 publicly.'}
    body.update(overrides)
    return body


class FakeClaude:
    """Records requests and returns a canned Messages API response."""

    def __init__(self, body=None, stop_reason='end_turn', error=None):
        self.requests, self.body, self.stop_reason, self.error = [], body or reply(), stop_reason, error
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self.create))

    def create(self, **request):
        self.requests.append(request)
        if self.error:
            raise self.error
        text = self.body if isinstance(self.body, str) else json.dumps(self.body)
        return SimpleNamespace(stop_reason=self.stop_reason, model='claude-opus-5-5',
                               stop_details=SimpleNamespace(category='cyber') if self.stop_reason == 'refusal' else None,
                               content=[SimpleNamespace(type='text', text=text)],
                               usage=SimpleNamespace(input_tokens=1200, output_tokens=300))


class FakeOpenAI:
    """Records Responses API requests and returns a canned response."""

    def __init__(self, body=None, status='completed', reason=None, refusal=False, error=None):
        self.requests, self.body, self.status, self.reason, self.refusal, self.error = [], body or reply(), status, reason, refusal, error
        self.responses = SimpleNamespace(create=self.create)

    def create(self, **request):
        self.requests.append(request)
        if self.error:
            raise self.error
        text = json.dumps(self.body)
        part = SimpleNamespace(type='refusal', refusal='no') if self.refusal else SimpleNamespace(type='output_text', text=text)
        return SimpleNamespace(status=self.status, model='gpt-6.2-astra',
                               incomplete_details=SimpleNamespace(reason=self.reason) if self.reason else None,
                               output=[SimpleNamespace(type='message', content=[part])],
                               output_text='' if self.refusal else text,
                               usage=SimpleNamespace(input_tokens=900, output_tokens=200))


class RedactorTests(unittest.TestCase):
    def test_masks_identifiers_and_restores_them(self):
        redactor = Redactor({'TENANT': 'acme-prod', 'PRINCIPAL': PRINCIPAL, 'RESOURCE': RESOURCE})
        text = (f'{PRINCIPAL} read {RESOURCE} in acme-prod from 203.0.113.7 and 2001:db8:0:0:1:0:0:1; '
                'account 444455556666, mail bob@example.org at 2026-11-01T12:00:00Z')
        masked = redactor.mask(text)
        for secret in (PRINCIPAL, RESOURCE, 'acme-prod', '203.0.113.7', '2001:db8', '444455556666', 'bob@example.org'):
            self.assertNotIn(secret, masked)
        self.assertIn('2026-11-01T12:00:00Z', masked)
        self.assertEqual(redactor.restore(masked), text)

    def test_same_value_gets_the_same_placeholder(self):
        redactor = Redactor({})
        self.assertEqual(redactor.mask('10.0.0.1 then 10.0.0.1 then 10.0.0.2'), 'IP_1 then IP_1 then IP_2')

    def test_short_identifiers_are_not_masked_as_text(self):
        self.assertEqual(Redactor({'RESOURCE': 'db'}).mask('the db was read'), 'the db was read')


class AssistantTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = InvestigationStore(self.temp.name)
        content = '\n'.join(record(f'evt-{index}', 9 + index) for index in range(1, 4)).encode()
        [self.case_id] = self.store.import_records(content, 'jsonl', 'Analyst', 'events.jsonl')['case_ids']
        self.detail = self.store.detail(self.case_id)

    def tearDown(self):
        self.temp.cleanup()

    def assistant(self, client, **config):
        return TriageAssistant(AssistantConfig(enabled=True, **config), client)

    def test_disabled_by_default(self):
        with self.assertRaisesRegex(AssistantUnavailable, '--ai-assistant'):
            TriageAssistant(AssistantConfig(), FakeClaude()).summarize(self.detail)

    def test_request_masks_identifiers_and_fences_untrusted_data(self):
        client = FakeClaude()
        self.assistant(client).summarize(self.detail)
        [request] = client.requests
        content = request['messages'][0]['content']
        self.assertTrue(content.startswith('<incident>\n') and content.endswith('\n</incident>'))
        for secret in (PRINCIPAL, RESOURCE, 'acme-prod', '203.0.113.7', '111122223333', 'alice@example.com'):
            self.assertNotIn(secret, content)
        self.assertIn('PRINCIPAL_1', content)
        self.assertEqual(request['system'], SYSTEM_PROMPT)
        self.assertEqual(request['model'], 'claude-opus-5-5')
        self.assertEqual(request['output_config']['format']['type'], 'json_schema')
        self.assertEqual((request['betas'], request['fallbacks']), ([FALLBACK_BETA], 'default'))
        self.assertNotIn('tools', request)

    def test_unmasked_when_redaction_is_off(self):
        client = FakeClaude()
        self.assistant(client, redact=False).summarize(self.detail)
        self.assertIn(PRINCIPAL, client.requests[0]['messages'][0]['content'])

    def test_reply_is_restored_and_unknown_event_ids_dropped(self):
        summary = self.assistant(FakeClaude()).summarize(self.detail)
        self.assertEqual(summary['summary'], f'{PRINCIPAL} read {RESOURCE} from 203.0.113.7.')
        self.assertEqual(summary['suspicious_points'][0]['event_ids'], ['evt-1'])
        # A placeholder that was never issued (the account is masked inside the principal) stays as written.
        self.assertEqual(summary['next_checks'][0], 'Confirm whether ACCOUNT_1 owns 203.0.113.7.')
        self.assertEqual((summary['model'], summary['redacted'], summary['events_total']), ('claude-opus-5-5', True, 3))
        self.assertEqual(summary['usage'], {'input_tokens': 1200, 'output_tokens': 300})

    def test_repeat_requests_are_cached_until_refresh(self):
        client = FakeClaude()
        assistant = self.assistant(client)
        self.assertFalse(assistant.summarize(self.detail)['cached'])
        self.assertTrue(assistant.summarize(self.detail)['cached'])
        assistant.summarize(self.detail, refresh=True)
        self.assertEqual(len(client.requests), 2)

    def test_models_without_server_fallback_omit_it(self):
        client = FakeClaude()
        self.assistant(client, model='claude-haiku-5-5').summarize(self.detail)
        self.assertNotIn('fallbacks', client.requests[0])

    def test_refusal_is_reported(self):
        with self.assertRaisesRegex(AssistantError, 'declined.*cyber'):
            self.assistant(FakeClaude(stop_reason='refusal')).summarize(self.detail)

    def test_truncated_and_malformed_replies_are_rejected(self):
        with self.assertRaisesRegex(AssistantError, 'cut off'):
            self.assistant(FakeClaude(stop_reason='max_tokens')).summarize(self.detail)
        with self.assertRaisesRegex(AssistantError, 'unexpected format'):
            self.assistant(FakeClaude(body='not json')).summarize(self.detail)
        with self.assertRaisesRegex(AssistantError, 'unexpected format'):
            self.assistant(FakeClaude(body=reply(suggested_conclusion='close it'))).summarize(self.detail)

    def test_service_errors_are_explained(self):
        AuthenticationError = type('AuthenticationError', (Exception,), {})
        with self.assertRaisesRegex(AssistantError, 'ANTHROPIC_API_KEY'):
            self.assistant(FakeClaude(error=AuthenticationError('401'))).summarize(self.detail)
        with self.assertRaisesRegex(AssistantError, 'No Claude credentials.*ant auth login'):
            self.assistant(FakeClaude(error=TypeError('Could not resolve authentication method. Expected one of api_key, '
                                                      'auth_token, or credentials to be set.'))).summarize(self.detail)
        APIConnectionError = type('APIConnectionError', (Exception,), {})
        with self.assertRaisesRegex(AssistantError, 'could not be reached'):
            self.assistant(FakeClaude(error=APIConnectionError('offline'))).summarize(self.detail)

    def test_credentials_are_resolved_again_after_a_missing_credentials_error(self):
        created = []

        class Sdk:
            @staticmethod
            def Anthropic(**options):
                created.append(options)
                missing = len(created) == 1
                return FakeClaude(error=TypeError('Could not resolve authentication method.') if missing else None)
        assistant = TriageAssistant(AssistantConfig(enabled=True))
        with mock.patch('cloud_threat.ai.assistant.importlib.import_module', return_value=Sdk):
            with self.assertRaisesRegex(AssistantError, 'No Claude credentials'):
                assistant.summarize(self.detail)
            self.assertEqual(assistant.summarize(self.detail)['suggested_conclusion'], 'threat')
        self.assertEqual(len(created), 2)

    def test_missing_sdk_explains_installation(self):
        assistant = TriageAssistant(AssistantConfig(enabled=True))
        with mock.patch('cloud_threat.ai.assistant.importlib.import_module', side_effect=ImportError):
            with self.assertRaisesRegex(AssistantUnavailable, r'cloud-threat-investigation\[ai\]'):
                assistant.summarize(self.detail)

    def test_chatgpt_request_masks_identifiers_and_uses_strict_schema(self):
        openai_client = FakeOpenAI()
        summary = TriageAssistant(AssistantConfig(enabled=True), clients={'openai': openai_client}).summarize(
            self.detail, provider='openai')
        [request] = openai_client.requests
        self.assertEqual(request['model'], 'gpt-6.2-astra')
        self.assertEqual(request['instructions'], SYSTEM_PROMPT)
        self.assertTrue(request['input'].startswith('<incident>\n'))
        for secret in (PRINCIPAL, RESOURCE, '203.0.113.7', 'alice@example.com'):
            self.assertNotIn(secret, request['input'])
        self.assertEqual(request['text']['format']['type'], 'json_schema')
        self.assertTrue(request['text']['format']['strict'])
        self.assertIs(request['store'], False)
        self.assertNotIn('tools', request)
        self.assertEqual((summary['provider'], summary['provider_label'], summary['model']),
                         ('openai', 'ChatGPT (OpenAI)', 'gpt-6.2-astra'))
        self.assertEqual(summary['summary'], f'{PRINCIPAL} read {RESOURCE} from 203.0.113.7.')

    def test_chatgpt_refusals_and_truncation_are_reported(self):
        def run(client):
            return TriageAssistant(AssistantConfig(enabled=True), clients={'openai': client}).summarize(self.detail, provider='openai')
        with self.assertRaisesRegex(AssistantError, 'ChatGPT declined'):
            run(FakeOpenAI(refusal=True))
        with self.assertRaisesRegex(AssistantError, 'ChatGPT declined'):
            run(FakeOpenAI(status='incomplete', reason='content_filter'))
        with self.assertRaisesRegex(AssistantError, 'cut off'):
            run(FakeOpenAI(status='incomplete', reason='max_output_tokens'))

    def test_missing_openai_key_is_explained_and_retried(self):
        created = []

        class Sdk:
            @staticmethod
            def OpenAI(**options):
                created.append(options)
                if len(created) == 1:
                    raise RuntimeError('Missing credentials. Please pass an `api_key`, or set the `OPENAI_API_KEY` '
                                       'environment variable.')
                return FakeOpenAI()
        assistant = TriageAssistant(AssistantConfig(enabled=True))
        with mock.patch('cloud_threat.ai.assistant.importlib.import_module', return_value=Sdk):
            with self.assertRaisesRegex(AssistantError, 'No ChatGPT credentials.*OPENAI_API_KEY'):
                assistant.summarize(self.detail, provider='openai')
            self.assertEqual(assistant.summarize(self.detail, provider='openai')['provider'], 'openai')

    def test_providers_are_cached_separately_and_unknown_ones_rejected(self):
        claude, openai_client = FakeClaude(), FakeOpenAI()
        assistant = TriageAssistant(AssistantConfig(enabled=True), clients={'claude': claude, 'openai': openai_client})
        assistant.summarize(self.detail)
        assistant.summarize(self.detail, provider='openai')
        self.assertTrue(assistant.summarize(self.detail, provider='claude')['cached'])
        self.assertEqual((len(claude.requests), len(openai_client.requests)), (1, 1))
        with self.assertRaisesRegex(ValueError, 'Select an AI provider'):
            assistant.summarize(self.detail, provider='gemini')

    def test_default_provider_can_be_chatgpt(self):
        openai_client = FakeOpenAI()
        config = AssistantConfig(enabled=True, provider='openai', openai_model='gpt-6.1-sol')
        TriageAssistant(config, clients={'openai': openai_client}).summarize(self.detail)
        self.assertEqual(openai_client.requests[0]['model'], 'gpt-6.1-sol')
        self.assertEqual(config.public()['model'], 'gpt-6.1-sol')

    def test_large_incidents_are_truncated_explicitly(self):
        events = [dict(self.detail['events'][0], event_id=f'e{index}') for index in range(MAX_EVENTS + 50)]
        payload = build_incident_payload({**self.detail, 'events': events})
        self.assertEqual((payload['events_total'], payload['events_included']), (MAX_EVENTS + 50, MAX_EVENTS))
        self.assertEqual(payload['events'][-1]['event_id'], f'e{MAX_EVENTS + 49}')

    def test_assessment_records_ai_assistance_in_the_audit_trail(self):
        detail = self.store.assess(self.case_id, 1, 'Analyst', 'threat', 'Public read from an unknown address.',
                                   {'model': 'claude-opus-5-5', 'generated_at': '2026-12-01T10:00:00+00:00'})
        entry = detail['history'][-1]['payload']
        self.assertEqual(entry['data']['ai_assisted']['model'], 'claude-opus-5-5')
        with self.assertRaisesRegex(ValueError, 'AI assistance'):
            self.store.assess(self.case_id, detail['case']['version'], 'Analyst', 'threat', 'Again.', {'model': 'x'})
        detail = self.store.assess(self.case_id, detail['case']['version'], 'Analyst', 'threat', 'Second opinion.',
                                   {'model': 'gpt-6.2-astra', 'generated_at': '2026-12-01T11:00:00+00:00', 'provider': 'openai'})
        self.assertEqual(detail['history'][-1]['payload']['data']['ai_assisted']['provider'], 'openai')
        with self.assertRaisesRegex(ValueError, 'Unknown AI provider'):
            self.store.assess(self.case_id, detail['case']['version'], 'Analyst', 'threat', 'Again.',
                              {'model': 'x', 'generated_at': 'now', 'provider': 'other'})


class AssistantApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.client, self.openai_client = FakeClaude(), FakeOpenAI()
        self.server = make_application(self.temp.name, 0, ai=AssistantConfig(enabled=True),
                                       ai_clients={'claude': self.client, 'openai': self.openai_client})
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f'http://127.0.0.1:{self.server.server_port}'
        self.token = re.search(r'name="workspace-token" content="([^"]+)"', urlopen(self.base).read().decode())[1]
        content = '\n'.join(record(f'evt-{index}') for index in range(1, 3)).encode()
        [self.case_id] = self.server.store.import_records(content, 'jsonl', 'Analyst', 'events.jsonl')['case_ids']

    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join(); self.temp.cleanup()

    def post(self, route, data):
        request = Request(self.base + route, data=json.dumps(data).encode(),
                          headers={'Content-Type': 'application/json', 'X-Workspace-Token': self.token})
        return json.load(urlopen(request))

    def test_summary_over_http(self):
        workspace = json.load(urlopen(self.base + '/api/workspace'))
        self.assertEqual({key: workspace['ai'][key] for key in ('enabled', 'provider', 'model', 'redact')},
                         {'enabled': True, 'provider': 'claude', 'model': 'claude-opus-5-5', 'redact': True})
        self.assertEqual([item['id'] for item in workspace['ai']['providers']], ['claude', 'openai'])
        summary = self.post(f'/api/cases/{self.case_id}/ai-summary', {})
        self.assertEqual((summary['suggested_conclusion'], summary['provider']), ('threat', 'claude'))
        summary = self.post(f'/api/cases/{self.case_id}/ai-summary', {'provider': 'openai'})
        self.assertEqual(summary['provider'], 'openai')
        self.assertEqual(len(self.openai_client.requests), 1)

    def test_unknown_provider_is_rejected(self):
        with self.assertRaises(HTTPError) as caught:
            self.post(f'/api/cases/{self.case_id}/ai-summary', {'provider': 'gemini'})
        self.assertEqual(caught.exception.code, 422)

    def test_service_failure_returns_a_clear_error(self):
        self.client.error = type('RateLimitError', (Exception,), {})('429')
        with self.assertRaises(HTTPError) as caught:
            self.post(f'/api/cases/{self.case_id}/ai-summary', {})
        self.assertEqual(caught.exception.code, 502)
        self.assertIn('rate limiting', json.load(caught.exception)['error'])

    def test_disabled_assistant_returns_conflict(self):
        self.server.assistant.config = AssistantConfig()
        with self.assertRaises(HTTPError) as caught:
            self.post(f'/api/cases/{self.case_id}/ai-summary', {})
        self.assertEqual(caught.exception.code, 409)


if __name__ == '__main__':
    unittest.main()
