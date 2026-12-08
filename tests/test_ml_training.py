import json
import math
from dataclasses import replace

import pytest


def test_validation_threshold_honors_false_positive_budget():
    from monitor.ml.train import choose_threshold
    assert choose_threshold([0,0,1,1], [.1,.9,.8,.95], max_fpr=0) == .95
    assert choose_threshold([0,0,1,1], [.1,.9,.8,.95], max_fpr=.5) == .8
    assert choose_threshold([0,1], [.5,.5], max_fpr=0) > .5


@pytest.mark.parametrize('labels,probabilities,budget', [
    ([0,1],[.1,float('nan')],.05), ([0,1],[.1,1.1],.05),
    ([1,1],[.1,.9],.05), ([0,1],[.1,.9],-1), ([0,1],[.1],.05),
])
def test_threshold_rejects_unusable_validation(labels, probabilities, budget):
    from monitor.ml.train import choose_threshold
    with pytest.raises(ValueError):
        choose_threshold(labels, probabilities, max_fpr=budget)


def examples():
    from monitor.ml.data import Sample, split_captures
    rows = []
    for label in (0,1):
        for group in range(10):
            for window in range(4):
                n = 2+window if not label else 100+window
                rows.append(Sample(f'{label}-{group}',label,window,(n,0,0,n,0,0,n,1)))
    return rows, split_captures(rows, seed=7)


def test_training_saves_reloadable_model_and_test_labels_cannot_change_fit(tmp_path):
    from monitor.ml.train import TrainingConfig, train
    pytest.importorskip('xgboost')
    from monitor.ml.data import FEATURE_NAMES
    rows, split = examples()
    config = TrainingConfig(seed=7, n_estimators=30, early_stopping_rounds=5, min_child_weight=1, n_jobs=1)
    report = train(rows, split, tmp_path/'a', provenance={'dataset':'synthetic test fixture'}, config=config)
    assert report['live_compatible'] is False
    assert report['feature_names'] == list(FEATURE_NAMES)
    assert report['reload_max_abs_error'] == 0
    assert report['dataset_summary'] == {'groups':20,'benign_groups':10,'ransomware_groups':10}
    assert report['test']['confusion_matrix'] == [[8,0],[0,8]]
    changed = [replace(s,label=1-s.label) if i in split['test'] else s for i,s in enumerate(rows)]
    other = train(changed, split, tmp_path/'b', provenance={'dataset':'synthetic test fixture'}, config=config)
    assert report['threshold'] == other['threshold']
    assert (tmp_path/'a/model.json').read_bytes() == (tmp_path/'b/model.json').read_bytes()
    assert other['test']['recall'] == 0
    assert json.loads((tmp_path/'a/metadata.json').read_text())['model_sha256'] == report['model_sha256']
    assert (tmp_path/'a/test-predictions.csv').exists()
    with pytest.raises(FileExistsError):
        train(rows, split, tmp_path/'a', provenance={}, config=config)


def test_training_rejects_leaky_splits_before_fitting(tmp_path):
    from monitor.ml.train import TrainingConfig, train
    pytest.importorskip('xgboost')
    rows, split = examples()
    split['train'].append(split['test'].pop())
    with pytest.raises(ValueError, match='capture'):
        train(rows, split, tmp_path/'bad', provenance={}, config=TrainingConfig())


def test_failed_artifact_write_leaves_no_partial_run_and_allows_retry(tmp_path, monkeypatch):
    from monitor.ml import train as module
    pytest.importorskip('xgboost')
    rows, split = examples()
    config = module.TrainingConfig(seed=7,n_estimators=10,early_stopping_rounds=3,min_child_weight=1,n_jobs=1)
    write_json = module._write_json
    def fail_marker(path, value):
        if path.name == 'metadata.json':
            path.write_text('{incomplete')
            raise OSError('simulated disk write failure')
        write_json(path,value)
    monkeypatch.setattr(module,'_write_json',fail_marker)
    with pytest.raises(OSError, match='simulated'):
        module.train(rows,split,tmp_path/'retry',{},config)
    assert not (tmp_path/'retry').exists()
    monkeypatch.setattr(module,'_write_json',write_json)
    module.train(rows,split,tmp_path/'retry',{},config)
    assert json.loads((tmp_path/'retry/metadata.json').read_text())['reload_max_abs_error'] == 0


def test_publication_preserves_a_directory_created_during_training(tmp_path, monkeypatch):
    from monitor.ml import train as module
    pytest.importorskip('xgboost')
    rows, split = examples()
    config = module.TrainingConfig(seed=7,n_estimators=10,early_stopping_rounds=3,min_child_weight=1,n_jobs=1)
    output = tmp_path/'race'
    write_json = module._write_json
    def external_creation(path, value):
        write_json(path,value)
        if path.name == 'metadata.json':
            output.mkdir(exist_ok=True)
            (output/'keep.txt').write_text('belongs to another invocation')
    monkeypatch.setattr(module,'_write_json',external_creation)
    with pytest.raises(FileExistsError):
        module.train(rows,split,output,{},config)
    assert sorted(p.name for p in output.iterdir()) == ['keep.txt']
    assert (output/'keep.txt').read_text() == 'belongs to another invocation'
