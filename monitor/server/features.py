from collections import Counter
from pathlib import PurePosixPath
from statistics import mean

def extract_features(events):
    counts = Counter(e.kind for e in events)
    paths = {(e.path or e.dest_path).casefold() for e in events}
    directories = {str(PurePosixPath(p.casefold()).parent) for e in events for p in (e.path,e.dest_path) if p}
    entropies = [e.entropy for e in events if e.entropy is not None]
    deltas = [e.entropy_delta for e in events if e.entropy_delta is not None]
    positive = [v for v in deltas if v > 0]
    modified_deltas = {}
    for event in events:
        if event.kind == 'modified' and event.entropy_delta is not None:
            key = event.path.casefold()
            modified_deltas[key] = max(modified_deltas.get(key, -8), event.entropy_delta)
    return dict(total=len(events), created=counts['created'],modified=counts['modified'],
                modified_files=len({e.path.casefold() for e in events if e.kind=='modified'}),
                modified_entropy_increases=list(modified_deltas.values()),
                deleted=counts['deleted'],renamed=counts['moved'],unique_files=len(paths),
                directories=len(directories),modification_rate=counts['modified']/10,
                rename_rate=counts['moved']/10,
                extension_changes=sum(1 for e in events if e.kind=='moved' and e.path and e.dest_path
                                      and PurePosixPath(e.path).suffix.casefold()!=PurePosixPath(e.dest_path).suffix.casefold()),
                entropy_mean=mean(entropies) if entropies else None,
                positive_entropy_delta=mean(positive) if positive else None,comparable_samples=len(deltas))
