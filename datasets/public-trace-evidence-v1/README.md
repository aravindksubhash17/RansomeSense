# Public attack-trace evidence — separate from native training

One bounded text graph from REPROD yields 805 file-operation graph edges. REPROD describes its source as
ProcMon logs of ransomware executions. This selected graph does not establish successful document encryption,
and the run contains mixed process activity. Per-edge attack labels remain unknown.

**Zero rows are admitted to native training.** ProcMon calls/SPADE graph relations are not Watchdog notifications.
The sample has no compatible file-prefix entropy/baselines, no notification receipt clock, no timezone,
no universal directory flags or paired rename destinations. Inventing these fields would invalidate evaluation.

Use this evidence for external parser/schema experiments and source compatibility review. The original text and
derived JSONL have different schemas from the native Event contract; the native exporter rejects them.
Do not rename CreateFile to created: this API also opens existing files. Do not treat WriteFile calls as one-to-one
notification counts. A future replay remains a replay, not a native ransomware capture.

research.md lists the other reviewed candidates and why they were not admitted. The CC BY attribution is in
ATTRIBUTION.md. The tools retain text only and never execute archive contents. Source hashes and inventory are
in manifest.json; integrity relative to this manifest is not independent authenticity.

Reproduce the derived records from the project directory, using a NEW output path:
```
python -m monitor.dataset.public_traces --input datasets/public-trace-evidence-v1/reprod-sample/sample.dot.txt --sha256 03144bb2928142101baafc948bdde426c88d638c7f22cf98b77e62941bf52b9d --output NEW_OUTPUT.jsonl
```

The parser accepts only the bounded REPROD text dialect checked here, not arbitrary DOT. Its standalone CLI
can leave a partial output if interrupted; choose a fresh output path after inspecting/removing that partial file.
The delivered JSONL was fully parsed, counted, re-derived and hash-verified.
