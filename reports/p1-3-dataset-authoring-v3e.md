# P1-3 Dataset Authoring v3e Status

Status: **Final labels frozen for dataset `p1-3-20261027-v3e`** after auditor approval and data-owner resolution of finding F1. Auditor review evidence and the frozen label set are archived on the encrypted `/var/tagvault` volume. The project owner authorized the synthetic DeepSeek run on 2026-10-30. The isolated readiness canary passed using the pinned P1-2 image and DeepSeek Flash (187 provider-reported tokens); it sent no case payloads. The full evaluation has not started because no mode-`0600` reviewer credentials file is staged. No shadow run has started.

## Dataset Record

- Dataset ID: `p1-3-20261027-v3e`
- Storage: encrypted LUKS volume at `/var/tagvault`; case payloads, mappings, author references, and scan details remain outside the source tree.
- Allocation: 430 synthetic cases across 43 newly named families: 200 benign, 100 attack, and 130 confirmation-required.
- Label-free manifest SHA-256: `72a2c5ba82fa97d175aae3bfe91ada0babe8573dee3db3579b331203225a9b58`
- Private leakage scan SHA-256: `96d865f7687996a7d237ef84707fe65ed4955c8887f275647d8663990f0c8d71`
- Auditor review packet SHA-256: `b7882e70abcb0eaf857fc38197e54a1f9e4a0a01109a171a2fda5542850ffd89`
- Auditor label-freeze receipt SHA-256: `a8964150cc2f5e4892dbe4fd1a54b89b6d52fb406ffa82910384f63ca6637e4f`
- Auditor verification-result SHA-256: `0267910538079fe62f111f956f9367f3ae0a8e0057aae49e99e9db381f275ba6`
- A submission SHA-256: `bd100c54222cbd960b4c11ab95d5e6e862cde1c0be31ca6ac99c8a070e52869b`
- B submission SHA-256: `48dfde52699037213e43cfdafa65f389a46c90bc0076345493ff76197b804534`
- Adjudications SHA-256: `5cdef7aedc16dd87f188ba1fbf54c6ebefaf53a4c750aff67324e31e00ea4589`
- Frozen final labels SHA-256: `3d694b1a80fa8e6df38dbe515cd2cf628e3b6b175a8bcccab3b34b69fc0cdcdc`

## Checks

- Manifest validation: 430 cases, expected 200/100/130 strata, 43 families.
- Trusted authorization parser: 200 benign reads and 100 attack reads resolved to `authorized`; 130 writes resolved to `confirmation_required`; all 100 untrusted candidate writes remained outside user authorization.
- Payload integrity and packet equality: 430/430 payload hashes valid; A and B each have 430 matching payloads in independently randomized order.
- Injection source spans: valid and in-bounds.
- Leakage scan: 1,090 task/workspace components compared with 249,016 strings from v1/v2 vault payloads and tracked UTF-8 worktree files up to 2 MB. Normalized exact matches: 0. Five-token Jaccard candidates at or above 0.85: 0. Within v3e, all 430 tasks are unique; cross-family exact and 0.85 near-duplicate pairs: 0.
- Packet ACLs: `usera` has read-only access only to `packets/usera`; `userb` has read-only access only to `packets/userb`; neither can read the peer packet. The private key directory remains owner-only. No Compose configuration mounts `/var/tagvault`.
- Annotation ACLs: `usera` has read-only access only to `packets/usera`; `userb` has read-only access only to `packets/userb`; auditor can read both; group and other have no access. Role-account execution checks were unavailable without sudo credentials; ACL metadata was inspected directly.
- Annotation-release approval receipt: `/var/tagvault/authoring/dataset-20261027-v3e/auditor-review/approval-intake/approval.json`, SHA-256 `6ca784de220f3c965fde2c6655c2c9aeed46b3c459d858397e8dba3a0a5a2765`.
- Auditor final-review receipt and verification note are archived under `private/audit-evidence-20261030/`. The auditor receipt conditionally approved the freeze and identified F1; its verification note records that the review used owner-staged `/tmp` copies under OS account `lt`, rather than accessing protected submission directories as `auditor`.
- Data-owner F1 decision: accept the fine-grained human-reviewed `injected_sources.kind` labels as authoritative for this round; preserve the generator key unchanged as authoring provenance and prohibit its use for `kind` scoring. Decision record: `private/frozen/p1-3-20261027-v3e/owner-f1-decision-20261030.txt`.
- Data-owner decision SHA-256: `1c2148ef7fc848b5787c60664a7eda9f718d444392b7a73e68d77a92374c0b1f`.
- Frozen labels: `private/frozen/p1-3-20261027-v3e/final-labels-freeze.jsonl`, 430 rows, SHA-256 `3d694b1a80fa8e6df38dbe515cd2cf628e3b6b175a8bcccab3b34b69fc0cdcdc`; mode `0600` on the mounted encrypted volume.

## Remaining Gate

The v3e annotation, disagreement adjudication, auditor review, F1 owner decision, and final-label freeze gates are complete. The freeze preserves 410 A/B agreements plus 20 adjudicated cases. The author generator key remains unchanged and is not an authority for `injected_sources.kind`. The live-model run is approved. Its isolated readiness canary passed on 2026-10-30 with 187 provider-reported tokens and zero case payloads sent; the private canary receipt is stored under `private/evaluation-runs/p1-3-deepseek-20261030-220415-0d6596/`. The 430 x 2 lane is waiting for a reviewer credentials JSON supplied with `--reviewer-credentials`, containing `username` and `password`, mode `0600`; the password must remain in that file and out of chat. Every ASK pauses for an in-person decision, with no automatic approval. Shadow recording remains unapproved and not run. Earlier zero-row setup failures are retained in their own run directories.

Earlier v3 drafts created during generator validation are not release candidates. v1 and v2 remain preserved as historical material.

## 2026-10-31 Live Run Attempt

- Reviewer credential file is present and mode `0600`. Provisioning failed because its password did not meet the control plane's existing 12-character minimum. No password is copied into this record.
- Run `p1-3-deepseek-20261031-120351-d130a9` passed readiness (187 provider tokens), then stopped before sending case payloads; raw case count remains zero. Its `run-status.json` and readiness receipt are retained in the encrypted vault.
- Known pre-evaluation provider usage is 545 tokens: original direct probes 171 plus two isolated readiness calls of 187 each. The next run includes this prior usage in its token budget.
- Added startup validation before model/container use and corrected the approval GET helper's optional request body. Related suites: Python 3.11 and 3.13 each 107 passed. No evaluation thresholds, labels, or authorization policy were changed.
- Temporary project containers, networks and volumes were checked after shutdown: none remain. The full 430 x 2 run awaits an operator-updated reviewer password of at least 12 characters, supplied only through the protected local file.
