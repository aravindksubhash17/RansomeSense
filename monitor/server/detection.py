"""Choose explainable rolling evidence without expanding the ten-second horizon."""
from monitor.contracts import Event
from monitor.server.rule_evidence import rule_features
from monitor.server.rules import score


def evaluate_window(rows, config, bucket):
    """Rows are endpoint-local, ordered, and exclude previously alerted evidence."""
    live = [(row, Event.model_validate_json(row['payload']))
            for row in rows if row['eligibility'] == 'live']
    ends = sorted({row['received_at'] for row, _ in live
                   if bucket <= row['received_at'] < bucket+10})
    best = None
    for end in ends:
        evidence = [(row, event) for row, event in live
                    if end-10 <= row['received_at'] <= end]
        features = rule_features([event for _, event in evidence])
        features['excluded'] = sum(row['eligibility'] != 'live'
                                   and end-10 <= row['received_at'] <= end for row in rows)
        decision = score(features, config)
        candidate = dict(features=features, decision=decision, window_start=end-10,
                         window_end=end, last_event_seq=max(row['seq'] for row, _ in evidence))
        # On a tie retain the latest complete interval, consuming the whole burst.
        if best is None or decision['score'] >= best['decision']['score']:
            best = candidate
    if best is None:
        features = rule_features([])
        features['excluded'] = sum(row['eligibility'] != 'live'
                                   and row['received_at'] >= bucket for row in rows)
        best = dict(features=features, decision=score(features, config),
                    window_start=bucket, window_end=bucket+10, last_event_seq=0)
    return best
