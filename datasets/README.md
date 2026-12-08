# Local collector datasets

Use `sentinel-local-v2`: the final controlled dataset recorded with fixed monotonic measurement boundaries and collection-thread health checks before shutdown. See its `DATASET_CARD.md` for contents and limitations.

`sentinel-local-v1` is a preliminary batch retained for audit, not training. Its older protocol lacks the required liveness evidence, and the current verifier rejects its schema. No real ransomware captures are present in either batch.
