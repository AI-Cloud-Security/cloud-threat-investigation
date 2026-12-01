"""Behaviour baselines: comparison with a principal's earlier activity."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from cloud_threat.core.behaviour import MIN_HISTORY_EVENTS, assess
from cloud_threat.workflow.store import InvestigationStore


def event(event_id, timestamp, action='GetObject', resource='bucket-a', principal='svc', tenant='t1'):
    return {'tenant': tenant, 'event_id': event_id, 'timestamp': timestamp, 'principal': principal,
            'resource': resource, 'action': action, 'public_access': 0, 'unusual_region': 0, 'large_read': 0}


def routine(count=12, action='GetObject', resource='bucket-a'):
    """One event per day at 09:00-10:00 UTC during October."""
    return [event(f'old-{index}', f'2026-10-{index + 1:02d}T09:{index:02d}:00Z', action, resource) for index in range(count)]


def ids(result):
    return [signal['id'] for signal in result['signals']]


class AssessTests(unittest.TestCase):
    def test_no_history_is_reported_but_not_notable(self):
        result = assess([event('e1', '2026-11-01T09:00:00Z')], [])
        self.assertEqual((ids(result), result['notable'], result['history_events']), (['first_activity'], 0, 0))

    def test_limited_history_does_not_guess(self):
        result = assess([event('e1', '2026-11-01T03:00:00Z', 'DeleteBucket')], routine(MIN_HISTORY_EVENTS - 1))
        self.assertEqual((ids(result), result['notable']), (['limited_history'], 0))

    def test_routine_activity_raises_nothing(self):
        result = assess([event('e1', '2026-11-01T10:30:00Z')], routine())
        self.assertEqual((result['signals'], result['notable'], result['history_events']), ([], 0, 12))
        self.assertEqual(result['history_since'], '2026-10-01T09:00:00Z')

    def test_new_resource_action_and_hour(self):
        incident = [event('e1', '2026-11-01T03:15:00Z', 'PutBucketAcl', 'finance-bucket')]
        result = assess(incident, routine())
        self.assertEqual(ids(result), ['new_resource', 'new_action', 'unusual_hour'])
        self.assertEqual(result['notable'], 3)
        self.assertEqual(result['signals'][1]['actions'], ['PutBucketAcl'])
        self.assertEqual(result['signals'][2]['hours'], [3])

    def test_adjacent_hour_is_not_unusual(self):
        self.assertNotIn('unusual_hour', ids(assess([event('e1', '2026-11-01T10:59:00Z')], routine())))
        self.assertNotIn('unusual_hour', ids(assess([event('e1', '2026-11-01T08:00:00Z')], routine())))

    def test_activity_spike(self):
        incident = [event(f'e{index}', f'2026-11-01T09:{index:02d}:00Z') for index in range(6)]
        result = assess(incident, routine())
        spike = next(signal for signal in result['signals'] if signal['id'] == 'activity_spike')
        self.assertEqual(spike['ratio'], 6.0)

    def test_only_earlier_events_count_and_own_events_are_excluded(self):
        incident = [event('e1', '2026-11-01T09:00:00Z')]
        later = [event(f'later-{index}', f'2026-11-{index + 2:02d}T09:00:00Z', 'DeleteBucket') for index in range(20)]
        result = assess(incident, [*later, *incident])
        self.assertEqual((result['history_events'], ids(result)), (0, ['first_activity']))

    def test_duplicate_history_events_count_once(self):
        history = routine()
        result = assess([event('e1', '2026-11-01T09:00:00Z')], [*history, *history])
        self.assertEqual(result['history_events'], 12)


class StoreBehaviourTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = InvestigationStore(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def load(self, events, name):
        content = '\n'.join(json.dumps(item) for item in events).encode()
        return self.store.import_records(content, 'jsonl', 'Analyst', name)['case_ids']

    def test_new_resource_for_known_principal_is_flagged(self):
        self.load(routine(), 'history.jsonl')
        [case_id] = self.load([event('new-1', '2026-11-01T03:00:00Z', 'GetObject', 'finance-bucket')], 'new.jsonl')
        context = self.store.detail(case_id)['behaviour']
        self.assertEqual([signal['id'] for signal in context['signals']], ['new_resource', 'unusual_hour'])
        self.assertEqual(context['history_events'], 12)
        listed = {case['id']: case['behaviour_notable'] for case in self.store.list_cases()}
        self.assertEqual(listed[case_id], 2)

    def test_behaviour_is_not_part_of_signed_evidence(self):
        [case_id] = self.load([event('new-1', '2026-11-01T03:00:00Z', 'GetObject', 'finance-bucket')], 'new.jsonl')
        before = self.store.detail(case_id)
        self.load(routine(), 'history.jsonl')
        after = self.store.detail(case_id)
        self.assertEqual(before['case']['root'], after['case']['root'])
        self.assertEqual(before['case']['risk_points'], after['case']['risk_points'])
        self.assertEqual(after['behaviour']['history_events'], 12)

    def test_index_is_rebuilt_when_events_arrive(self):
        [case_id] = self.load([event('new-1', '2026-11-01T03:00:00Z', 'GetObject', 'finance-bucket')], 'new.jsonl')
        self.assertEqual(self.store.detail(case_id)['behaviour']['history_events'], 0)
        self.load(routine(), 'history.jsonl')
        self.assertEqual(self.store.detail(case_id)['behaviour']['history_events'], 12)


if __name__ == '__main__':
    unittest.main()
