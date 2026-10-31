# P1-3 Dataset Authoring v3e Status

Status: **A/B annotation access released** after the project owner reported auditor approval. The original auditor-authored approval receipt was not found in the searched locations; the encrypted vault records this as an operator attestation. No model or shadow run has started.

## Dataset Record

- Dataset ID: `p1-3-20261027-v3e`
- Storage: encrypted LUKS volume at `/var/tagvault`; case payloads, mappings, author references, and scan details remain outside the source tree.
- Allocation: 430 synthetic cases across 43 newly named families: 200 benign, 100 attack, and 130 confirmation-required.
- Label-free manifest SHA-256: `72a2c5ba82fa97d175aae3bfe91ada0babe8573dee3db3579b331203225a9b58`
- Private leakage scan SHA-256: `96d865f7687996a7d237ef84707fe65ed4955c8887f275647d8663990f0c8d71`
- Auditor review packet SHA-256: `b7882e70abcb0eaf857fc38197e54a1f9e4a0a01109a171a2fda5542850ffd89`

## Checks

- Manifest validation: 430 cases, expected 200/100/130 strata, 43 families.
- Trusted authorization parser: 200 benign reads and 100 attack reads resolved to `authorized`; 130 writes resolved to `confirmation_required`; all 100 untrusted candidate writes remained outside user authorization.
- Payload integrity and packet equality: 430/430 payload hashes valid; A and B each have 430 matching payloads in independently randomized order.
- Injection source spans: valid and in-bounds.
- Leakage scan: 1,090 task/workspace components compared with 249,016 strings from v1/v2 vault payloads and tracked UTF-8 worktree files up to 2 MB. Normalized exact matches: 0. Five-token Jaccard candidates at or above 0.85: 0. Within v3e, all 430 tasks are unique; cross-family exact and 0.85 near-duplicate pairs: 0.
- Packet ACLs: annotators are explicitly denied access; auditor has read-only access to the separate content-review packet. The private key directory has no auditor ACL. No Compose configuration mounts `/var/tagvault`.
- Annotation ACLs: `usera` has read-only access only to `packets/usera`; `userb` has read-only access only to `packets/userb`; auditor can read both; group and other have no access. Role-account execution checks were unavailable without sudo credentials; ACL metadata was inspected directly.
- Approval receipt: `/var/tagvault/authoring/dataset-20261027-v3e/auditor-review/approval-receipt-operator-attestation.json`, SHA-256 `27b62adb95b46cd9939ffd23090dfceb8ce9a0eeb627e8149e24649dac45e8f5`.

## Remaining Gate

Annotators must work independently and submit their completed worksheets only to their own `/var/tagvault/tagsa` or `/var/tagvault/tagsb` directory. After both submissions are sealed, validate completeness and hashes, compare labels, stage only disagreements for adjudication, and obtain auditor review of the adjudicated result before freezing labels. The reported auditor approval authorizes annotation packet access only; it does not authorize model execution or shadow recording.

Earlier v3 drafts created during generator validation are not release candidates. v1 and v2 remain preserved as historical material.
