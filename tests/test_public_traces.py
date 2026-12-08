import pytest

DOT='''digraph G {
"aa" [label="type:Process\\nname:sample.exe\\npid:123" shape=box];
"bb" [label="type:Artifact\\nclass:File System\\npath:C:\\test.txt" shape=ellipse];
"aa" -> "bb" [label="type:WasGeneratedBy\\noperation:CreateFile\\ndatetime:1/13/2023 6:57:54 PM\\ntime:6:57:54.9255799 PM\\ndetail:OpenResult: Opened" color=red];
}
'''


def test_public_calls_preserve_semantics_and_unknown_ground_truth():
    from monitor.dataset.public_traces import parse_reprod
    rows=parse_reprod(DOT)
    assert len(rows)==1
    record=rows[0]
    assert record['operation']=='CreateFile' and record['detail']=='OpenResult: Opened'
    assert record['original_time']=='6:57:54.9255799 PM'
    assert record['timezone'] is None and record['attack_label'] is None
    assert record['native_training_eligible'] is False
    assert record['feature_profile']=='reprod_graph_v1'
    assert not {'entropy','entropy_delta','kind','received_at'} & record.keys()


def test_public_trace_cannot_enter_native_feature_windows():
    from monitor.dataset.public_traces import parse_reprod
    from monitor.dataset.schema import make_windows
    with pytest.raises(ValueError):
        make_windows(parse_reprod(DOT),start='2026-12-08T00:00:00Z',end='2026-12-08T00:00:10Z',source_kind='simulated_attack')
    with pytest.raises(ValueError):
        make_windows([],start='2026-12-08T00:00:00Z',end='2026-12-08T00:00:10Z',source_kind='public_attack')


@pytest.mark.parametrize('text',[DOT.replace('"aa" -> "bb"','"ff" -> "bb"'),
                                DOT.replace(' shape=box',' unsupported=box'),
                                DOT.replace('"bb" [','"aa" ['), 'x'*(5*1024*1024+1)],
                         ids=['unknown_node','malformed_statement','duplicate_node','oversized'])
def test_malformed_or_oversized_public_graph_is_rejected(text):
    from monitor.dataset.public_traces import parse_reprod
    with pytest.raises(ValueError):parse_reprod(text)
