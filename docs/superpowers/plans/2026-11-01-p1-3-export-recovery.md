# P1-3 source export recovery

Scope: continue the owner's approved 430 x 2 run after the archived failed
attempt. No label, threshold, detection, or enforcement changes. Historical
reports and private attempt directories remain unchanged.

- [x] Reproduce denied-read export failure with tests. Add trusted transport
  session/request/trace/call execution identities to gateway request audit.
  Export a separate read-only evidence bundle; retain the frozen scan contract
  and existing strict exporter. Require execution proof for denied reads and
  exact scans for completed/withheld reads; missing/conflicting proof fails.
- [x] Journal Agent response and accounting before collection, requested keys
  and returned evidence before validation, and SQLite backup plus final
  accounting before cleanup. Private durable writes must never overwrite.
  Preserve the original failure and report backup failure independently.
- [x] Test loader-to-final-label mapping using synthetic data. Explicitly set
  container-readable harness directory permissions under a private run root,
  so inherited umask cannot break startup.
- [ ] Run focused Python 3.11/3.13 tests, commit source, run product CI/build,
  bind final revision/image, and run real zero-model Docker checks including
  denied and withheld reads and collection-failure evidence preservation.
- [x] Reconcile the previous attempt's unknown usage or record a justified
  conservative upper bound before any further model request. 12,674 is only
  the known lower bound, never the cumulative budget baseline.

Execution audit additions are content-free and do not change the signed
source-scan event contract. All case material stays inside the encrypted
private output; no tag-vault mounts are given to containers. A collection
failure never becomes a valid measurement or PASS.

## Implementation and recovery notes

The real Agent exposes raw JSON-RPC ids; normalize them with the same
canonical JSON encoding as gateway audit before joining. A dedicated red
regression covers the live string-id representation (the earlier hand-made
fixtures already contained encoded ids).

Final accounting replies are retained but must pass success/type validation.
RPC deadlines cover lock acquisition, nonblocking request writes, and response
reads; graceful close is bounded and a wedged transport is terminated.
A model error or missing usage retains the unknown token reservation and stops
the run. Known provider overruns retain the reported token increment.

The owner reported the failed attempt cost as less than CNY 0.01. The official
DeepSeek pricing page (https://api-docs.deepseek.com/zh-cn/quick_start/pricing,
retrieved 2026-11-01) lists CNY 0.02 per million tokens as the minimum
`deepseek-flash` standard tariff (off-peak cached input). Thus count the entire
attempt as at most 500,000 tokens; readiness 16 is included, not added again.
The first-case upper bound is 499,984 and the cumulative budget upper bound is
12,658 + 16 + 499,984 = 512,658. This is an attestation-based conservative
bound, not recovered actual usage. The cost statement, pricing snapshot,
calculation, and bound ledger are hashed in the new recovery evidence.

The encrypted private ledger is admitted only once using an O_EXCL receipt.
A subsequent attempt requires reconciling the new attempt; do not remove its
admission marker merely to retry. The public preparation report contains no
case contents, credentials, or held-out labels.

Rejected source evidence retains requested identities, a structured error,
and the final consistent audit database backup. Only validated projected
bundles become per-case `source-evidence.json`; neither absent receipts nor
invalid scans become normal source observations.

Release verification after the source commit is recorded in
`reports/product-release-p1-3-export-recovery-20261101/README.md` so rebuilding
reports does not move the source revision after image binding.
