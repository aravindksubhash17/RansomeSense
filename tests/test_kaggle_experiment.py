import importlib.util
import pytest


def test_exact_80_20_split_and_group_split_disjointness(ml_dependencies):
    assert importlib.util.find_spec('monitor.ml.kaggle_experiment') is not None, 'Kaggle experiment is missing'
    from monitor.ml.kaggle_experiment import split_rows
    from monitor.ml.benchmark_data import Example
    rows = [Example(str(i),str(i//2),str(i//2),'train',(i//2)%2,tuple([i//2]*15)) for i in range(100)]
    fit, test = split_rows(rows,'stratified_rows',42)
    assert len(fit) == 80 and len(test) == 20 and not set(fit)&set(test)
    assert set(fit)|set(test) == set(range(100))
    fit, test = split_rows(rows,'grouped_patterns',42)
    assert not {rows[i].group for i in fit}&{rows[i].group for i in test}
    assert set(fit)|set(test) == set(range(100))


def test_csv_label_mapping_and_identifier_exclusion(tmp_path,ml_dependencies):
    assert importlib.util.find_spec('monitor.ml.kaggle_experiment') is not None
    from monitor.ml.kaggle_experiment import read_pe
    from monitor.ml.benchmark_data import PE_FEATURES
    path=tmp_path/'pe.csv'
    path.write_text(','.join(['FileName','md5Hash',*PE_FEATURES,'Benign'])+'\n'+
                    ','.join(['sample','a'*32,*['1']*15,'1'])+'\n'+
                    ','.join(['other','b'*32,*['1']*15,'0'])+'\n')
    rows=read_pe(path)
    assert [r.label for r in rows] == [0,1]
    assert len(rows[0].features) == 15 and rows[0].group == rows[1].group


def test_dataset_report_is_operator_only(setup):
    from fastapi.testclient import TestClient
    app, _, _=setup
    with TestClient(app) as client:
        assert client.get('/api/dataset-evaluation').status_code == 401
        client.post('/auth/login',json={'password':'a-long-test-password'})
        assert client.get('/api/dataset-evaluation').json()['report'] is None
