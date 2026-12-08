# Git false-alert correction

The user requested removal of the measured Git false alerts with regression tests preserving ransomware-like detection.
The three captured checkout/repack sessions produced 13 alerts: all combine volume and deletion counts; four also count
temporary pack/index renames as extension changes. Simple distinct counting alone still produces all 13 alerts.

Approaches considered: globally raising thresholds would weaken attack coverage; excluding .git would create an unjustified
blind spot. The implementation choice is distinct mutation counts plus a narrow, window-local Git maintenance pattern.
A successfully sampled, positively sized matching staged pack/idx installation in the same repository may account for old object/pack cleanup,
known temporary locks and the associated staging renames. Unmatched or incomplete patterns do not qualify. Metadata
replacement deletions require an observed replacement. Recreated object paths, measured entropy changes and conflicting
successfully sampled object sizes remain suspicious. Recreation includes ordinary and inbound move destinations; another
fully matched staged pack installation is maintenance context because adjacent real repacks can reuse the same pack name.
Windows metadata changes before deletion also emit modified notifications; a bare modified notification alone cannot
distinguish content mutation from Git clearing a read-only attribute. Missing samples remain missing, not invented zero.

This is a behavioral heuristic, not trusted process attribution or proof that Git authored the events. An attacker that
exactly imitates the maintenance sequence on the same object-store paths remains ambiguous without stronger telemetry.
The match is interval-local, not a causal link from each deletion to a particular installed pack. Adjacent Git rounds can
overlap in one interval. A batch containing object deletions and matching pack installation can therefore qualify even if
the deletion observations precede that installation. Earlier separately received alert evidence is still retained.
Ordinary files, unknown .git files, bulk extension renames, original-object deletion without matching maintenance, and
entropy rises must retain their evidence. Simultaneous benign Git activity must not suppress attacks elsewhere.

Keep canonical raw feature extraction and existing datasets byte-for-byte unchanged. Derive separate rule counts and context
from eligible events only, within each existing ten-second candidate interval. Record a new policy identifier in decisions.
Do not train a model or alter collector sampling. Test actual capture replay, synthetic edge cases and existing regression.
The already-known beyond-prefix overwrite blind spot must be reported honestly, not counted as a new success.
