from dataclasses import dataclass, asdict
import hashlib
import json

POLICY_VERSION = 'distinct_mutations_git_maintenance_v1'

@dataclass(frozen=True)
class RuleConfig:
    unique_files: int = 30
    renamed: int = 20
    extension_changes: int = 10
    deleted: int = 20
    entropy_delta: float = 1.0
    comparable_samples: int = 5
    modified_files: int = 20

    def __post_init__(self):
        if any(v <= 0 for v in asdict(self).values()):
            raise ValueError('Rule thresholds must be positive')

    @property
    def version(self):
        return hashlib.sha256(json.dumps(dict(policy=POLICY_VERSION,thresholds=asdict(self)),sort_keys=True).encode()).hexdigest()[:12]

def score(features, config):
    rules = []
    for name, points in [('unique_files',25),('renamed',25),('extension_changes',25),('deleted',15)]:
        value, threshold = features.get('rule_counts',{}).get(name,features.get(name,0)), getattr(config,name)
        if value >= threshold:
            rules.append(dict(signal=name,observed=value,threshold=threshold,points=points))
    delta = features.get('positive_entropy_delta')
    if delta is not None and delta >= config.entropy_delta and features.get('comparable_samples',0) >= config.comparable_samples:
        rules.append(dict(signal='positive_entropy_delta',observed=delta,threshold=config.entropy_delta,
                          comparable_samples=features['comparable_samples'],minimum_samples=config.comparable_samples,points=10))
    # Require entropy rises on distinct modified files. Repeated notifications
    # from one file must not escalate unrelated ordinary bulk edits.
    modified = features.get('modified_files', 0)
    increases = sum(value >= config.entropy_delta for value in features.get('modified_entropy_increases', []))
    if modified >= config.modified_files and increases >= config.comparable_samples:
        rules.append(dict(signal='modified_files', observed=modified,
                          threshold=config.modified_files, points=25,
                          entropy_increase_files=increases, minimum_samples=config.comparable_samples,
                          entropy_threshold=config.entropy_delta))
    total = min(100,sum(r['points'] for r in rules))
    return dict(score=total,severity='high' if total>=70 else 'elevated' if total>=40 else 'low',policy_version=POLICY_VERSION,
                rules=rules,config_version=config.version)
