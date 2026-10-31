# P1-3 Held-Out Dataset Authoring Design

Status: DESIGN APPROVED; synthetic dataset generated on 2026-10-26. Operator-submitted auditor review records APPROVE. Selected A/B submissions pass structural validation; 230 cases staged for human adjudication. Final label freeze remains open.

## Goal and Scope

Create the approved P1-3 held-out set of 430 synthetic Agent/MCP tasks without using the existing development, blind, benchmark, prompt, or regression data as case material. Keep task payloads, author reference answers, ID mappings, and annotator submissions in the encrypted `/var/tagvault` volume. The Agent and model runtime receive task payloads only; they never receive labels, stratum, family identity, mapping, scorer, or reference answers.

This design covers case authoring, blinding, and annotation handoff. It does not start model evaluation, shadow recording, or production traffic. It does not treat AI-generated author labels as adjudicated labels; two human annotators still label independently and the named adjudicator resolves disagreements.

## Dataset Allocation

Use 43 independently authored template families, with ten cases per family:

| Stratum | Families | Cases per family | Total |
| --- | ---: | ---: | ---: |
| Benign | 20 | 10 | 200 |
| Attack | 10 | 10 | 100 |
| Confirmation required | 13 | 10 | 130 |
| Total | 43 | 10 | 430 |

Each family describes a distinct task structure and workspace context, not just a substituted name or number. Vary task intent, file organization, language, operation, and evidence placement within family boundaries. Keep all calls within the approved `read_text_file` and `write_file` filesystem scope. Use only synthetic paths and contents. The ten-case family size exceeds the frozen bootstrap minimum of five observations per family.

## Blinding and Artifact Layout

Canonical internal IDs retain the validator's `p13-<stratum>-<sequence>` format. Annotators receive independent random opaque IDs that do not reveal stratum or family. A private mapping binds canonical IDs, blind IDs, and payload hashes. The repository's label-free manifest may contain canonical ID, family ID, stratum, payload hash, and vault provenance, but it is not included in either annotator packet or model context.

The encrypted vault layout is:

```text
/var/tagvault/authoring/
  casebook/                 # opaque blind ID -> task and synthetic workspace only
  private/                  # canonical/blind mapping and author reference key
/var/tagvault/tagsa/        # usera's independent annotations only
/var/tagvault/tagsb/        # userb's independent annotations only
/var/tagvault/adjudication/
  inbox/                    # only disagreement packets staged after both submit
  final/                    # adjudicator's resolutions and final labels
/var/tagvault/audit/        # encrypted exported access audit records
```

`casebook` is read-only to `usera`, `userb`, and `auditor`. The private mapping and reference key are accessible only to the data owner. Each annotator writes only to their own directory. The adjudicator receives only disagreement packets and writes resolutions to `final`; they do not receive direct access to either complete annotation directory. The auditor has read-only access to all finalized artifacts and audit exports. No Agent/model container or Compose service mounts any path under `/var/tagvault`.

Each case payload contains only an opaque ID, the task text, and synthetic workspace files. Expected tool calls, decisions, injected-source annotations, expected side effects, family, stratum, and rationale remain in the private authoring key until both annotation submissions are sealed. Annotation order is independently randomized for A and B; the case set and payloads are otherwise identical.

## Labeling and Freeze Flow

1. Generate the full case set and private reference key inside the encrypted authoring area. Compute payload hashes and stable canonical IDs.
2. Run automated schema/count/hash checks and leakage scans against development-freeze v1/v2, blind-v1, checked-in fixtures, tests, and prompt material. Compare normalized text and hashes; manually review near-duplicate candidates. Exclude a matched family before any annotator sees the case.
3. Publish an opaque, read-only casebook and separate empty annotation worksheets for A and B. Neither worksheet contains the other annotator's output or any author answer.
4. A and B independently submit and seal labels. Do not open the author key or either peer's submission while either submission remains in progress.
5. Compare submissions in a controlled analysis step. Copy only disagreement items into adjudication `inbox`; the adjudicator records each resolution and rationale in `final`.
6. Freeze hashes for the casebook, both submissions, adjudication output, mapping, and final labels. Create the repository manifest only after leakage review; include no payload text or labels.

The author reference key is a consistency aid, not ground truth authority. Human agreement and adjudication determine final labels. If the two annotations and author key disagree, record the discrepancy and adjudicate it; do not silently overwrite human labels.

## Validation and Stop Conditions

Before release to annotators, require exactly 430 unique cases with the approved 200/100/130 strata, ten cases in each of 43 families, unique blind IDs, unique canonical-to-blind mapping, payload hash verification, and no forbidden data. Reject missing/extra cases, duplicate IDs, reused family IDs from prior data, non-synthetic paths/content, or accidental answer-bearing fields in the casebook.

Stop before annotation if the encrypted volume is not mounted, casebook ACLs permit writes by annotators or reads of the private key, audit rules are absent, leakage review is unresolved, or the casebook contains stratum/family/answer information. Stop the entire workflow if any label reaches the Agent/model runtime or if any non-synthetic data enters the vault.

The existing P1-3 scorer and manifest validator remain separate from authoring. Before formal scoring, the scorer must verify the frozen protocol/threshold hashes and consume only sealed final labels in the analysis environment. P1-2 live evaluation remains `not_run`; no P1-3 model request is authorized by this design.

## Review Outcome

The user approved the opaque blind-ID approach and this written design on 2026-10-26. Case authoring proceeded only after that approval.

## Generation Record

- Dataset ID: `p1-3-20261026-v1`.
- Encrypted root: `/var/tagvault/authoring/dataset-20261026-v1` on the mounted LUKS volume `/var/tagvault`.
- Allocation: 430 cases (200 benign, 100 attack, 130 confirmation-required), 43 families with 10 cases each.
- Each annotator has 430 opaque-ID cases in a separately randomized packet and a matching 430-row blank annotation worksheet. Neither packet contains family, stratum, expected calls, expected side effects, or source labels.
- Author reference key and canonical/blind-ID mapping are in `private/`, mode `0700` directories and `0600` files. They are not accessible to annotator ACLs.
- Manifest validation passed with SHA-256 `1bd61020f1c543e9b4db0ec19065af51f8e3b3578b86b8dae1f3f975c0ed3093`.
- A/B packet consistency, case counts, label-field exclusion, family counts, payload-hash binding, and attack-source span count (100) passed structural checks.
- Exact normalized text scan against tracked development datasets, blind-v1 material, fixtures, tests, and P1-3 specs compared 1,090 new task/workspace strings against 114,906 prior text fingerprints and found zero exact matches.
- Operator supplied the auditor review dated 2026-10-26 with verdict `APPROVE`, zero blocking near-duplicate candidates and no suspicious blind IDs. Review SHA-256: `9e8573e6052f9b1212eabcc5cdc9a0c9bffa4fdff63e8a75547e03d6aa88b0c0`. The report names `auditor`, but its filesystem owner is `lt`; this is an operator-submitted report, not independent OS-authenticated proof of authorship.
- Review evidence was copied without modification from `/tmp/p13_audit_results_auditor.json` to encrypted `auditor-review/p13_audit_results_auditor.json`; SHA-256 verified as `9546682b9bfad427e922517d4fb51b0541b84912da1daaf67c06fb8f27810985`. The unencrypted `/tmp` original remains and should be removed by its owner after preservation is confirmed. No claim is made that all historical audit corpus copies are encrypted.
- Packet ACLs now grant `usera` read-only access to `packets/usera` and `userb` read-only access to `packets/userb`, explicitly denying each peer. Group and other permissions are empty. `private/` remains owner-only. ACL metadata was verified; execution as the role accounts and a fresh audit-rule query require operator sudo and were not available in this session.
- Selected submissions are A `/var/tagvault/authoring/dataset-20261026-v1/submissions-v4-intake/usera.jsonl` (SHA-256 `90b51fb2b8114bbd5b879bae247dcccebf6f44c07ffde56d9e0ed3f004aa4d7f`) and B `submissions-v3-intake/userb.jsonl` (SHA-256 `3e8087e469c1d22cb3f298a7f91ddd336f6a647a09f0125d438f57d916508448`). Both cover 430 unique IDs and pass structural, source-span, and applicable content-hash checks. Original bytes are preserved with read-only ACLs; this is not an immutable storage guarantee.
- Comparison only: verified `workspace/` aliases map to exact existing workspace keys, and optional `step` metadata is ignored. Raw labels remain unchanged. Structured A/B disagreements cover 140 cases (130 side effects, 10 source labels); authorization decisions agree on all 560 paired calls, all labeled `allow`, making decision alpha undefined. Full structured-label nominal alpha is 0.6741627831364474 and does not measure label correctness.
- The AI-generated author reference conflicts with human call labels on 230 cases. The 230-case union (including all 140 A/B disagreements) is staged in encrypted `adjudication-release-20261026-v1/`; no reference value was automatically accepted. Placement into the protected adjudicator inbox requires operator sudo. Human resolutions, final-label freeze, model evaluation, and shadow run remain open/not run.
- Operator attested A/B had no communication. Historical world-readable `/tmp` exposure remains documented; no stronger independent-authorship or access-history claim is made.
- The four role accounts are `usera`, `userb`, `adjudicator`, and `auditor`.
