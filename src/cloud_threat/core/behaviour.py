"""Behaviour compared with a principal's earlier activity.

Each incident is compared with the same principal's events in the same tenant
that happened *before* the incident's first event, taken from other incidents
in the workspace. Later activity never changes an earlier incident's result.

Signals are investigation context, like the ATT&CK mapping: they are computed
when an incident is read and are not part of the signed evidence or the score.
"""
from collections import Counter
from datetime import datetime
from statistics import median
from typing import Any, Iterable

MIN_HISTORY_EVENTS = 10
SPIKE_MIN_EVENTS = 5
SPIKE_RATIO = 3.0
HOUR_TOLERANCE = 1


def parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace('Z', '+00:00'))


def _near_known_hour(hour: int, known: set[int]) -> bool:
    return any(min((hour - other) % 24, (other - hour) % 24) <= HOUR_TOLERANCE for other in known)


def _signal(signal_id: str, title: str, detail: str, notable: bool = True, **extra: Any) -> dict[str, Any]:
    return {'id': signal_id, 'title': title, 'detail': detail, 'notable': notable, **extra}


def assess(incident: list[dict[str, Any]], earlier: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Compare normalized incident events with the principal's earlier events.

    ``earlier`` may contain any events of the same tenant and principal; only
    those before the incident's first event and not part of the incident are used.
    """
    if not incident:
        return {'history_events': 0, 'history_since': None, 'signals': [], 'notable': 0}
    own_ids = {event['event_id'] for event in incident}
    start = min(parse_time(event['timestamp']) for event in incident)
    history: dict[str, dict[str, Any]] = {}
    for event in earlier:
        if event['event_id'] not in own_ids and parse_time(event['timestamp']) < start:
            history.setdefault(event['event_id'], event)
    past = list(history.values())
    since = min((event['timestamp'] for event in past), key=parse_time) if past else None
    result: dict[str, Any] = {'history_events': len(past), 'history_since': since, 'signals': []}
    signals = result['signals']
    if not past:
        signals.append(_signal('first_activity', 'First activity seen for this principal',
                               'No earlier events for this principal in this workspace, so there is no baseline to compare with.',
                               notable=False))
    elif len(past) < MIN_HISTORY_EVENTS:
        signals.append(_signal('limited_history', 'Limited history',
                               f'Only {len(past)} earlier events for this principal; at least {MIN_HISTORY_EVENTS} are needed '
                               'for a reliable comparison.', notable=False))
    else:
        resources = {event['resource'] for event in past}
        resource = incident[0]['resource']
        if resource not in resources:
            signals.append(_signal('new_resource', 'First access to this resource',
                                   f'This principal has not accessed {resource} in {len(past)} earlier events.'))
        known_actions = {event['action'] for event in past}
        new_actions = sorted({event['action'] for event in incident} - known_actions)
        if new_actions:
            signals.append(_signal('new_action', 'Actions not seen before for this principal',
                                   'New: ' + ', '.join(new_actions) + '.', actions=new_actions))
        known_hours = {parse_time(event['timestamp']).hour for event in past}
        odd_hours = sorted({parse_time(event['timestamp']).hour for event in incident
                            if not _near_known_hour(parse_time(event['timestamp']).hour, known_hours)})
        if odd_hours:
            signals.append(_signal('unusual_hour', 'Activity at unusual hours',
                                   'Events at ' + ', '.join(f'{hour:02d}:00' for hour in odd_hours)
                                   + ' UTC, outside the hours this principal is usually active.', hours=odd_hours))
        daily = Counter(parse_time(event['timestamp']).date() for event in past)
        typical = median(daily.values())
        busiest_day, busiest = Counter(parse_time(event['timestamp']).date() for event in incident).most_common(1)[0]
        if busiest >= SPIKE_MIN_EVENTS and busiest >= SPIKE_RATIO * typical:
            signals.append(_signal('activity_spike', 'Activity spike',
                                   f'{busiest} events on {busiest_day.isoformat()} compared with a typical {typical:g} per active day.',
                                   ratio=round(busiest / typical, 1)))
    result['notable'] = sum(1 for signal in signals if signal['notable'])
    return result
