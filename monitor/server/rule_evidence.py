"""Window-local mutation evidence; raw collector features remain unchanged.

Git maintenance is a bounded behavioral pattern, not process authentication.
Only matched, sampled staged pack/index installs can explain object-store cleanup.
"""
from collections import defaultdict
from pathlib import PurePosixPath
import re

from monitor.server.features import extract_features

HASH=r'(?:[0-9a-f]{40}|[0-9a-f]{64})'
STAGED=re.compile(r'objects/pack/\.tmp-\d+-pack-('+HASH+r')\.(pack|idx|rev)\Z')
PACK=re.compile(r'objects/pack/pack-('+HASH+r')\.(pack|idx|rev)\Z')
LOOSE=re.compile(r'objects/[0-9a-f]{2}/(?:[0-9a-f]{38}|[0-9a-f]{62})\Z')
INITIAL=re.compile(r'objects/pack/tmp_(pack|idx|rev)_[a-z0-9]+\Z')
PACK_INFO=re.compile(r'objects/info/packs_[a-z0-9]+\Z')


def _git_path(path):
    if not path:return None,None
    parts=path.casefold().split('/')
    if '.git' not in parts:return None,None
    index=parts.index('.git')
    return '/'.join(parts[:index+1]),'/'.join(parts[index+1:])


def _installation(event):
    if event.kind!='moved' or event.boundary_move:return None
    root,source=_git_path(event.path);other,destination=_git_path(event.dest_path)
    if not root or root!=other:return None
    before=STAGED.fullmatch(source);after=PACK.fullmatch(destination)
    if (before and after and before.groups()==after.groups()
            and event.sample_status=='ok' and event.entropy is not None
            and event.size is not None and event.size>0):
        return root,*after.groups()
    return None


def rule_features(events):
    """Accept only the eligible events from one candidate evidence interval."""
    events=list(events)
    features=extract_features(events)
    installs=defaultdict(set)
    for event in events:
        installed=_installation(event)
        if installed:
            root,pack_hash,suffix=installed
            installs[root,pack_hash].add(suffix)
    complete={key for key,suffixes in installs.items() if {'pack','idx'}<=suffixes}
    roots={root for root,_ in complete}
    mutations=set()
    sampled_sizes=defaultdict(set)
    first_deleted={}
    for event in events:
        path=event.path.casefold() if event.path else None
        # Windows also reports attribute changes as modified before Git prunes
        # read-only objects. Only a measured change overrides cleanup context;
        # missing samples remain missing in the raw features and entropy rules.
        if event.kind=='modified' and event.entropy_delta is not None and event.entropy_delta!=0:
            mutations.add(path)
        sampled_path=event.dest_path if event.kind=='moved' else event.path
        _,sampled_relative=_git_path(sampled_path)
        sampled_object=bool(sampled_relative and (LOOSE.fullmatch(sampled_relative) or PACK.fullmatch(sampled_relative)))
        if sampled_object and event.sample_status=='ok' and event.size is not None:
            sampled_sizes[sampled_path.casefold()].add(event.size)
        if event.kind=='deleted':first_deleted[path]=min(first_deleted.get(path,event.observed_at),event.observed_at)
    mutations.update(path for path,sizes in sampled_sizes.items() if len(sizes)>1)
    for event in events:
        target=event.dest_path if event.kind=='moved' else event.path
        path=target.casefold() if target else None
        _,relative=_git_path(target)
        # Object recreation can conceal destructive replacement. Lock reuse and
        # an observed atomic index/HEAD replacement are normal Git metadata work.
        object_path=bool(relative and (LOOSE.fullmatch(relative) or PACK.fullmatch(relative)))
        installation=_installation(event)
        # Adjacent repacks can reinstall the same pack name. Only the fully
        # matched staged installation qualifies; ordinary/inbound moves do not.
        matched_install=installation is not None and installation[:2] in complete
        if (event.kind in {'created','moved'} and object_path and path in first_deleted
                and event.observed_at>=first_deleted[path] and not matched_install):
            mutations.add(path)

    replacements={};maintenance_moves=set()
    for event in events:
        if event.kind!='moved' or not event.path or not event.dest_path or event.boundary_move:continue
        root,source=_git_path(event.path);other,destination=_git_path(event.dest_path)
        if root not in roots or root!=other:continue
        staged=STAGED.fullmatch(destination);initial=INITIAL.fullmatch(source)
        installation=_installation(event)
        is_pack=(installation is not None and installation[:2] in complete)
        is_staging=bool(staged and initial and staged[2]==initial[1] and (root,staged[1]) in complete)
        is_replacement=(destination in {'index','head'} and source==destination+'.lock'
                        or destination=='objects/info/packs' and PACK_INFO.fullmatch(source))
        if is_pack or is_staging or is_replacement:
            maintenance_moves.add((event.path.casefold(),event.dest_path.casefold()))
        if is_replacement and event.sample_status=='ok' and event.entropy is not None:
            target=event.dest_path.casefold()
            replacements[target]=max(replacements.get(target,event.observed_at),event.observed_at)

    deleted=set();accounted=set();moves=set()
    for event in events:
        if event.kind=='deleted':
            path=event.path.casefold();root,relative=_git_path(path)
            explained=False
            if root in roots and path not in mutations:
                explained=bool(LOOSE.fullmatch(relative) or PACK.fullmatch(relative)
                               or relative in {'auto_merge.lock','packed-refs.lock'})
                explained=explained or (path in replacements and event.observed_at<=replacements[path])
            if explained:accounted.add(path)
            else:deleted.add(path)
        elif event.kind=='moved':
            pair=(event.path.casefold() if event.path else None,event.dest_path.casefold() if event.dest_path else None)
            if pair not in maintenance_moves:moves.add(pair)
    features['rule_counts']=dict(deleted=len(deleted),renamed=len(moves),
        extension_changes=sum(bool(source and destination) and PurePosixPath(source).suffix!=PurePosixPath(destination).suffix
                              for source,destination in moves))
    features['git_maintenance']=dict(repositories=sorted(roots),pack_pairs=len(complete),
                                     accounted_deleted_paths=len(accounted-deleted),accounted_move_pairs=len(maintenance_moves))
    return features
