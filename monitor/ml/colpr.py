"""Small CoLPR-inspired tabular model, NOT the published system-wide CoLPR.

Paired masking/jitter views are synthetic perturbations, not Inborn concurrent
application captures. Training is offline; inference uses only bounded NumPy
arrays. See docs/colpr.md for the research and validation limitations.
"""
import math

from monitor.dataset.schema import FEATURE_NAMES, PROFILE

METHOD = 'colpr_inspired_tabular_v1'


def _embedding(x, weights):
    import numpy as np
    hidden = np.maximum(x @ weights[0]+weights[1], 0)
    output = hidden @ weights[2]+weights[3]
    norm = np.sqrt(np.sum(output*output, axis=1, keepdims=True)+1e-8)
    return hidden, output/norm, norm


def _contrastive_loss_grad(x, weights, temperature):
    """Symmetric NT-Xent; first/second halves hold matching augmented views."""
    import numpy as np
    hidden, z, norm = _embedding(x, weights)
    size = len(x)
    paired = (np.arange(size)+size//2) % size
    logits = z @ z.T / temperature
    np.fill_diagonal(logits, -np.inf)
    shifted = logits-logits.max(axis=1, keepdims=True)
    exp = np.exp(shifted)
    sums = exp.sum(axis=1, keepdims=True)
    loss = float(np.mean(np.log(sums[:, 0])-shifted[np.arange(size), paired]))
    ds = exp/sums
    ds[np.arange(size), paired] -= 1
    dz = ((ds+ds.T) @ z)/(size*temperature)
    du = (dz-z*np.sum(dz*z, axis=1, keepdims=True))/norm
    dh = (du @ weights[2].T)*(hidden > 0)
    return loss, [x.T @ dh, dh.sum(axis=0), hidden.T @ du, du.sum(axis=0)]


def _fit_encoder(x, *, epochs, seed):
    import numpy as np
    rng = np.random.default_rng(seed)
    weights = [rng.normal(0, math.sqrt(2/15), (15, 32)), np.zeros(32),
               rng.normal(0, math.sqrt(2/32), (32, 8)), np.zeros(8)]
    momentum = [np.zeros_like(w) for w in weights]
    variance = [np.zeros_like(w) for w in weights]
    losses, step = [], 0
    for _ in range(epochs):
        indices = rng.permutation(len(x))
        epoch_losses = []
        for start in range(0, len(indices), 64):
            batch = x[indices[start:start+64]]
            if len(batch) < 2:
                continue
            views = [batch*(rng.random(batch.shape) >= .1)+rng.normal(0, .05, batch.shape)
                     for _ in range(2)]
            loss, grads = _contrastive_loss_grad(np.concatenate(views), weights, .2)
            if not math.isfinite(loss) or any(not np.isfinite(g).all() for g in grads):
                raise ValueError('Contrastive training produced nonfinite gradients')
            step += 1
            for i, gradient in enumerate(grads):
                gradient = np.clip(gradient, -5, 5)
                momentum[i] = .9*momentum[i]+.1*gradient
                variance[i] = .999*variance[i]+.001*gradient**2
                weights[i] -= .003*(momentum[i]/(1-.9**step))/(np.sqrt(variance[i]/(1-.999**step))+1e-8)
            epoch_losses.append(loss)
        losses.append(float(np.mean(epoch_losses)))
    return weights, losses


class ContrastiveModel:
    """Validated numeric JSON payload with cached arrays for cheap inference."""
    def __init__(self, payload):
        import numpy as np
        try:
            if (payload['method'] != METHOD or payload['feature_profile'] != PROFILE
                    or payload['feature_names'] != list(FEATURE_NAMES) or len(payload['layers']) != 2
                    or payload['activation'] != 'relu' or payload['input_clip'] != 8):
                raise ValueError('contract')

            def array(value, shape):
                result = np.asarray(value, dtype=float)
                if result.shape != shape or not np.isfinite(result).all() or (np.abs(result) > 1e6).any():
                    raise ValueError('dimensions or values')
                return result

            self.mean = array(payload['mean'], (15,))
            self.scale = array(payload['scale'], (15,))
            if (self.scale <= 0).any():
                raise ValueError('scale')
            self.weights = []
            for layer, shape in zip(payload['layers'], ((15,32),(32,8))):
                self.weights.extend((array(layer['weights'], shape), array(layer['bias'], (shape[1],))))
            self.head = array(payload['head']['weights'], (8,))
            self.bias = float(array(payload['head']['bias'], ()))
            self.threshold = float(payload['threshold'])
            if not math.isfinite(self.threshold) or not 0 <= self.threshold <= 1.000001:
                raise ValueError('threshold')
        except (KeyError, TypeError, ValueError, OverflowError) as error:
            raise ValueError('Contrastive artifact has invalid parameters') from error

    def embed(self, matrix):
        import numpy as np
        matrix = np.asarray(matrix, dtype=float)
        if (matrix.ndim != 2 or matrix.shape[1] != 15 or not np.isfinite(matrix).all()
                or (matrix < 0).any() or (matrix > 1e12).any()):
            raise ValueError('Contrastive input violates native feature contract')
        standardized = np.clip((np.log1p(matrix)-self.mean)/self.scale, -8, 8)
        return _embedding(standardized, self.weights)[1]

    def predict(self, matrix):
        import numpy as np
        logits = self.embed(matrix) @ self.head+self.bias
        return 1/(1+np.exp(-np.clip(logits, -64, 64)))


def train_colpr(data, *, epochs=120, seed=20261208):
    import numpy as np
    from sklearn.linear_model import LogisticRegression
    from threadpoolctl import threadpool_limits
    from monitor.ml.benchmark_data import validate_dataset
    from monitor.ml.hybrid import calibration_threshold, feature_matrix

    if data.profile != PROFILE or type(epochs) is not int or not 10 <= epochs <= 300:
        raise ValueError('Contrastive training requires native data and 10..300 epochs')
    split = validate_dataset(data)
    # Materialize only training and benign validation. Test values cannot affect fitting.
    train = [data.rows[i] for i in split['train'] if data.rows[i].features[0] > 0]
    valid = [data.rows[i] for i in split['validation'] if data.rows[i].features[0] > 0 and data.rows[i].label == 0]
    if len(train) < 8 or not valid or {r.label for r in train} != {0, 1}:
        raise ValueError('Contrastive training needs active training classes and benign validation')
    matrix = feature_matrix([dict(zip(FEATURE_NAMES, r.features)) for r in train])
    validation = feature_matrix([dict(zip(FEATURE_NAMES, r.features)) for r in valid])
    unique = np.unique(matrix, axis=0)
    if len(unique) < 4:
        raise ValueError('Contrastive training needs at least four distinct active patterns')
    with threadpool_limits(limits=1):
        transformed = np.log1p(unique.astype(float))
        mean, scale = transformed.mean(axis=0), transformed.std(axis=0)
        scale[scale < .1] = 1.
        x = np.clip((transformed-mean)/scale, -8, 8)
        weights, losses = _fit_encoder(x, epochs=epochs, seed=seed)
        payload = dict(method=METHOD, feature_profile=PROFILE, feature_names=list(FEATURE_NAMES),
                       activation='relu', input_clip=8, mean=mean.tolist(), scale=scale.tolist(),
                       layers=[dict(weights=weights[i].tolist(), bias=weights[i+1].tolist()) for i in (0,2)],
                       head=dict(weights=[0.]*8, bias=0.), threshold=1.)
        model = ContrastiveModel(payload)
        head = LogisticRegression(C=1., class_weight='balanced', solver='lbfgs', max_iter=500, random_state=seed)
        head.fit(model.embed(matrix), [r.label for r in train])
        if int(head.n_iter_[0]) >= 500:
            raise ValueError('Contrastive classification head did not converge')
        payload['head'] = dict(weights=head.coef_[0].tolist(), bias=float(head.intercept_[0]))
        model = ContrastiveModel(payload)
        # Live inference is one window at a time. Batched BLAS can round scores
        # differently by multiple ULPs and invalidate nextafter tie handling.
        payload['threshold'] = calibration_threshold([float(model.predict(row[None, :])[0]) for row in validation])
        payload['training'] = dict(seed=seed, epochs=epochs, encoder_rows=len(unique), head_rows=len(train),
            calibration_rows=len(valid), encoder_uses_labels=False, test_used_for_training=False,
            encoder_loss='NT-Xent; temperature 0.2', epoch_losses=losses,
            augmentation='two standardized-space views: 10% masking, Gaussian jitter std 0.05',
            calibration='active benign validation only; <=1% empirical FPR',
            head='balanced logistic regression, C=1, frozen normalized embeddings',
            limitation='CoLPR-inspired adaptation; no system-wide telemetry or Inborn application pairs')
        ContrastiveModel(payload)
    return payload
