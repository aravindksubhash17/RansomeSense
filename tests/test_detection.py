import pytest
from conftest import event

@pytest.mark.parametrize('field,below,at,points', [
    ('unique_files',29,30,25),('renamed',19,20,25),('extension_changes',9,10,25),('deleted',19,20,15)])
def test_rule_boundaries(field,below,at,points):
    from monitor.server.rules import score, RuleConfig
    assert score({field:below},RuleConfig())['score'] == 0
    assert score({field:at},RuleConfig())['score'] == points

def test_entropy_minimum_and_severity():
    from monitor.server.rules import score, RuleConfig
    cfg = RuleConfig()
    assert score(dict(comparable_samples=4,positive_entropy_delta=1),cfg)['score'] == 0
    assert score(dict(comparable_samples=5,positive_entropy_delta=.99),cfg)['score'] == 0
    d = score(dict(comparable_samples=5,positive_entropy_delta=1),cfg)
    assert d['score'] == 10 and d['severity'] == 'low'
    assert score(dict(unique_files=30,deleted=20),cfg)['severity'] == 'elevated'
    d = score(dict(unique_files=30,renamed=20,deleted=20,comparable_samples=5,positive_entropy_delta=1),cfg)
    assert d['score'] == 75 and d['severity'] == 'high'
    assert d['rules'][0]['observed'] == 30

def test_features_distinct_case_and_moves():
    from monitor.contracts import Event
    from monitor.server.features import extract_features
    rows = [event(path='A/file.txt',kind='modified',entropy=7,entropy_delta=None),
            event(path='a/FILE.txt',kind='modified',entropy=8,entropy_delta=1),
            event(path='b/a.txt',dest_path='c/a.changed',kind='moved',entropy_delta=-1)]
    f = extract_features([Event(**e) for e in rows])
    assert f['unique_files'] == 2 and f['directories'] == 3
    assert f['modified'] == 2 and f['modification_rate'] == .2
    assert f['extension_changes'] == 1 and f['comparable_samples'] == 2
    assert f['positive_entropy_delta'] == 1 and f['entropy_mean'] == 7.5
