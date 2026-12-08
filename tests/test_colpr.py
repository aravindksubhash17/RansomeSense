"""Real training, gradient and data-boundary checks for the contrastive extension."""
from dataclasses import replace
import copy
import importlib.util

import pytest


@pytest.fixture(scope='module')
def data():
    pytest.importorskip('numpy')
    pytest.importorskip('sklearn')
    from monitor.dataset.schema import FEATURE_NAMES, PROFILE
    from monitor.ml.benchmark_data import Dataset, Example
    rows = []
    for partition in ('train', 'validation', 'test'):
        for label in (0, 1):
            for i in range(16):
                n = 2+i%5 if label == 0 else 40+i
                values = (n, 0, n, n, 0, 0, n, 1, n/10, 0, 0,
                          4.0 if label == 0 else 7.9, .01 if label == 0 else 3.1, n, label*n)
                rows.append(Example(f'{partition}-{label}-{i}', f'{partition}-{label}',
                                    f'{partition}-{label}', partition, label, values))
    return Dataset(PROFILE, FEATURE_NAMES, tuple(rows), {'purpose':'test only'})


def module():
    assert importlib.util.find_spec('monitor.ml.colpr') is not None, 'Contrastive implementation is missing'
    from monitor.ml import colpr
    return colpr


def test_trained_contrastive_model_learns_and_survives_json_roundtrip(data):
    import json
    import numpy as np
    from monitor.ml.hybrid import feature_matrix
    colpr = module()
    payload = colpr.train_colpr(data, epochs=30)
    model = colpr.ContrastiveModel(json.loads(json.dumps(payload, allow_nan=False)))
    scores = model.predict(feature_matrix([dict(zip(data.feature_names, r.features)) for r in data.rows[:32]]))
    assert np.isfinite(scores).all() and (scores >= 0).all() and (scores <= 1).all()
    assert scores[16:].mean() > scores[:16].mean()+.3
    assert payload['method'] == 'colpr_inspired_tabular_v1'
    assert payload['training']['encoder_rows'] == 21  # 5 benign + 16 malicious unique patterns
    assert payload['training']['test_used_for_training'] is False
    assert payload['training']['calibration_rows'] == 16


def test_test_data_and_malicious_validation_cannot_influence_training(data):
    colpr = module()
    baseline = colpr.train_colpr(data, epochs=20)
    changed = replace(data, rows=tuple(replace(r, features=tuple(100000. for _ in r.features))
                    if r.partition == 'test' or (r.partition == 'validation' and r.label == 1) else r
                    for r in data.rows))
    assert colpr.train_colpr(changed, epochs=20) == baseline


def test_repeated_benign_calibration_respects_live_single_window_rounding():
    pytest.importorskip('sklearn')
    from pathlib import Path
    from monitor.ml.benchmark_data import load_native_data
    from monitor.ml.hybrid import feature_matrix
    colpr = module()
    native = load_native_data(Path(__file__).resolve().parents[1]/'datasets'/'sentinel-apps-v3')
    # Real benign cache-churn window. Batch and singleton BLAS differed by more
    # than one ULP, making every repeat flag under the old batch calibration.
    repeated = (38.,16.,0.,0.,16.,6.,38.,4.,0.,.6,0.,4.686536572491617,None,0.,0.)
    changed = replace(native, rows=tuple(replace(r, features=repeated)
                    if r.partition == 'validation' and r.label == 0 else r for r in native.rows))
    payload = colpr.train_colpr(changed)
    model = colpr.ContrastiveModel(payload)
    single = feature_matrix([dict(zip(native.feature_names,repeated))])
    assert float(model.predict(single)[0]) < payload['threshold']


def test_contrastive_gradient_matches_finite_difference():
    pytest.importorskip('numpy')
    import numpy as np
    colpr = module()
    rng = np.random.default_rng(9)
    x = rng.normal(size=(6, 15))
    weights = [rng.normal(0, .2, (15, 32)), np.full(32, .1),
               rng.normal(0, .2, (32, 8)), np.full(8, .1)]
    loss, grads = colpr._contrastive_loss_grad(x, weights, .2)
    assert np.isfinite(loss)
    for layer, index in ((0,(3,4)), (1,(4,)), (2,(4,2)), (3,(2,))):
        old = weights[layer][index]
        weights[layer][index] = old+1e-6
        above, _ = colpr._contrastive_loss_grad(x, weights, .2)
        weights[layer][index] = old-1e-6
        below, _ = colpr._contrastive_loss_grad(x, weights, .2)
        weights[layer][index] = old
        assert grads[layer][index] == pytest.approx((above-below)/2e-6, abs=2e-6)


@pytest.mark.parametrize('damage', ['scale', 'weights', 'nonfinite', 'order'])
def test_model_rejects_invalid_parameters(data, damage):
    colpr = module()
    payload = copy.deepcopy(colpr.train_colpr(data, epochs=10))
    if damage == 'scale': payload['scale'][0] = 0
    if damage == 'weights': payload['layers'][0]['weights'] = [[1]]
    if damage == 'nonfinite': payload['head']['bias'] = float('nan')
    if damage == 'order': payload['feature_names'].reverse()
    with pytest.raises(ValueError, match='[Cc]ontrastive'):
        colpr.ContrastiveModel(payload)
