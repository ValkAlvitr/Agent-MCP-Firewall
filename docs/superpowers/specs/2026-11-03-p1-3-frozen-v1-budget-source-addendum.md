# P1-3 frozen-v1 budget-source addendum

Status: **superseded** by `2026-11-03-p1-3-frozen-v1-budget-source-addendum-v2.md`.
The owner later corrected the no-use statement and this baseline must not be
used. Historical text follows. The owner
stated “我们这个key自从上次结束之后就没用过” and explicitly chose
“批准使用封存账本＋未使用声明”. This supplements the approved frozen-v1
run design; it changes the accepted budget evidence source only.

The new source is `sealed_ledger_plus_owner_attestation`. It must never be
reported as a new provider-console observation. Prior-run manifest admission
1,608,827 plus verified final provider-reported increment 1,022,549 equals
**2,631,376** cumulative tokens, leaving **2,368,624** of the unchanged
5,000,000-token cap. The final accounting has zero reserved tokens and no
usage error; both cleanup and evidence receipts report success.

The old run is `p1-3-deepseek-20261101-215001-37b925`, under
`/var/tagvault/authoring/dataset-20261027-v3e/private/evaluation-runs/`.
The loader pins and rechecks these complete artifact byte hashes:

| Artifact | SHA-256 |
| --- | --- |
| run-manifest.json | `10d8c594e853a73c261d3a8238317504967d235b8e8f6d1595e5f99aa71c3035` |
| final-model-accounting.json | `c182cdeb74890dc05725e07d703823ac03c1f85a0b2c782b9b3b6a9e7c4214fb` |
| cleanup-result.json | `f97c8f9cef6bd753e1dc02655029f6e6f7785de6ce5b28d360d270fd75ab4bca` |
| evidence-preservation-result.json | `aa6a6d3d86e4fee3ab5cde29778895cf0c4ff3eb5320b21b6cf15005474b78f7` |

A separate private owner-attestation record binds the original declaration
and source approval, project-owner role, timestamp, prior run, and exact
`p1-3-20261102-v1-single-run` scope. The baseline binds that record by path
and SHA-256. The statement applies to this one approved run, for at most
24 hours from its original recorded timestamp, including no-request
preparation; it is invalidated by intervening key use. The runner never
refreshes that timestamp. A separate exclusive admission keyed to the
attestation hash plus a stable owner-approval scope identity prevents reuse
even if either JSON document or its timestamp is changed.

The original console source remains available with its ten-minute freshness
requirement. Ledger tampering, nonzero/invalid accounting, missing receipts,
wrong scope, future/expired statements, mismatched totals or reused admission
stop before any model request. Any failed setup still consumes admission.

No measurement protocol, threshold, frozen label, dataset partition, model,
endpoint, random seed, repetition count, reservation rule or no-retry rule is
changed. The authorized schedule remains the 430-case holdout twice, with
no extra canary. This addendum grants no production traffic, branch merge,
label export or additional model-run attempt.
