from dataclasses import dataclass, asdict
import hashlib
import json

@dataclass(frozen=True)
class RuleConfig:
    unique_files: int = 30
    renamed: int = 20
    extension_changes: int = 10
    deleted: int = 20
    entropy_delta: float = 1.0
    comparable_samples: int = 5

    def __post_init__(self):
        if any(v <= 0 for v in asdict(self).values()):
            raise ValueError('Rule thresholds must be positive')

    @property
    def version(self):
        return hashlib.sha256(json.dumps(asdict(self),sort_keys=True).encode()).hexdigest()[:12]

def score(features, config):
    rules = []
    for name, points in [('unique_files',25),('renamed',25),('extension_changes',25),('deleted',15)]:
        value, threshold = features.get(name,0), getattr(config,name)
        if value >= threshold:
            rules.append(dict(signal=name,observed=value,threshold=threshold,points=points))
    delta = features.get('positive_entropy_delta')
    if delta is not None and delta >= config.entropy_delta and features.get('comparable_samples',0) >= config.comparable_samples:
        rules.append(dict(signal='positive_entropy_delta',observed=delta,threshold=config.entropy_delta,
                          comparable_samples=features['comparable_samples'],minimum_samples=config.comparable_samples,points=10))
    total = min(100,sum(r['points'] for r in rules))
    return dict(score=total,severity='high' if total>=70 else 'elevated' if total>=40 else 'low',
                rules=rules,config_version=config.version)
