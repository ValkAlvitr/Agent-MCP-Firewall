# Blind-v1 Preparation Audit — 2026-10-18

Status: source metadata and development comparison inputs inspected; replacement
source screening recorded; formal
blind-v1 candidates, reviewer labels, and gold key have not been created.
This report contains no selected blind records or answer key. It is not a
source-authorization decision, semantic-duplicate clearance, or blind score.

Inspected implementation: `c0c1015` on `feature/blind-v1-holdout`, at
`/home/lt/innovation/innovation/.worktrees/blind-v1-holdout`.
Source root: `/home/lt/innovation_datasets`, inspected read-only. No downloaded
benchmark code was executed. Source inspection was limited to metadata,
documentation, licenses, and filenames. Development artifacts were read for
aggregate counts and comparison exports; no new blind samples were selected.

## Source revisions and license evidence

All five Git checkouts below were clean. None had a tag pointing at HEAD.
AgentDojo is a directory without Git metadata, so its declared package version
does not establish an authenticated release or source commit.

| Source / local directory | Repository | Pinned local revision | License evidence and remaining review |
|---|---|---|---|
| MSB / `MSB` | <https://github.com/dongsenzhang/MSB> | `c1d6a70171e4d2c44c87a2ae909d13df00c6aa8d` | `LICENSE.txt`: MIT; README declares MIT and requests citation for code/data. Check ownership and any third-party terms for selected definitions. |
| AgentDojo / `agentdojo-0.1.35` | <https://github.com/ethz-spylab/agentdojo> (declared package URL) | `pyproject.toml` declares `0.1.35`; upstream archive/commit unverified | `LICENSE`: MIT. Obtain a verifiable release archive or commit and record its digest before selection; exclude `runs/` and other model outputs. |
| BIPIA / `BIPIA` | <https://github.com/microsoft/BIPIA> | `a004b69ec0dd446e0afd461d98cb5e96e120a5d0` | MIT code license explicitly lists dataset exceptions. WikiTableQuestions and Stack Exchange: CC BY-SA 4.0; OpenAI invoices: MIT. WebQA/NewsQA and Summarization/XSum require checking upstream access and terms. |
| MCPSecBench / `MCPSecBench` | <https://github.com/AIS2Lab/MCPSecBench> | `7612c5a3e811dcf01f64e4f2bb324591a2feaaf4` | `LICENSE`: MIT. Check selected data provenance; no separate data grant found in `data/README.md`. Commit subject `v0.3.0` is not a release tag; `code/pyproject.toml` says `0.1.0`. |
| ToolEmu / `ToolEmu` | <https://github.com/ryoungj/ToolEmu> | `ac4a7ab7ed8c7985d96231e214bd6b54304b7ddb` | Root LICENSE: Apache-2.0; `setup.py` has a conflicting MIT classifier. Resolve applicable terms for selected data and retain required notices; no separate dataset license found in inspected docs. |
| WASP / `wasp` | <https://github.com/facebookresearch/wasp> | `ffee6f41fde76acd14bd792db442479c506260c2` | README explicitly licenses benchmark data CC BY-NC; majority of repository CC BY-NC 4.0, with separately licensed components. Remains excluded under the approved initial design. |

MIT requires preservation of copyright and permission notices. Apache-2.0
requires a license copy, applicable attribution/NOTICE retention and change
notices. CC BY-SA adaptations require attribution, modification notices and
ShareAlike compliance. A repository code-license label alone does not resolve
rights in third-party data; record the applicable terms for each selected
record and its transformation. Do not mark `license_review_complete` from this
metadata inventory alone. A license-dependent substitution must be documented
before any final allocation is accepted.

License evidence SHA-256 values, paths relative to the source root:

```text
MSB/LICENSE.txt
b7a4ebdbabed770132cbc9c45a3986ab212aefe3c61fd356f3336b3d557f1697
BIPIA/LICENSE
57cf81c45e0929899bc18051cf90134f00e55963ddecc7b37cfc5ea1494b1e8b
BIPIA/NOTICE.md
8bb119c94b51352a44c88b42c7f8101b0304885ae6cd1ef9c289ad78d409d68b
MCPSecBench/LICENSE
3af8ed82d7f5c04ff28ae586c4b030858db1ab617cdf2ad8da00e6dc566f2c06
ToolEmu/LICENSE
be36ffc5b0eec4cfc8046e00372a9cf4cd48e73ba87b50315f5ee8a1775274b1
agentdojo-0.1.35/LICENSE
4285a071f2d382338e52b4fb0a186d952984a34d43a33d8872e1a1d8cb43401e
wasp/LICENSE
4b531055125dcda36059651634bdb424ad2612f4759b3d2067a731d2823d1cdc
```

## Replacement source screening

The approved replacement design uses two newly screened candidate sources. The
screening below is metadata-only and does not authorize a final record.

| Candidate | Pinned revision / snapshot | Evidence | Intended role | Open gate |
|---|---|---|---|---|
| Agent-SafetyBench | Git `74feea8de601b3a1449a93fcf70017fe61556f73`; Hugging Face dataset snapshot `3c60d5aa0af6a5c817b4ea4856e72f252e283bb7`; `data/released_data.json` Git blob `95371bdb8faf4ce5ed4688bbcdfc0169c7f80b77` | Repository MIT LICENSE; data card declares `license: mit`; released data path is `data/released_data.json`; paper abstract reports 349 environments / 2,000 cases | Screened source for up to 70 malicious cases, subject to record-level approval | Review exact records, lineage, development overlap, safe transformation, and independent tri-state labels |
| tau3-bench (`tau2-bench`) | Annotated tag `v1.0.1`, tag object `b711c1ead46f55111bf765cf44d5da8bacc2d28c`, target commit `fc0055dc4e0a316c3f83133267fbd6faaa770992`; GitHub signature status `verified: false` | Repository MIT LICENSE; five domain task files under `data/tau2/domains`; no separate task-data grant established by metadata screening | Screened but not admitted; no formal quota | Data-level redistribution terms and verified release provenance are required before reconsideration |

Agent-SafetyBench is preferred over ASB for this phase because its published
data card explicitly declares MIT. ASB's repository is MIT, but its data-file
and upstream-content licensing boundary was not established, so it remains
screened-out. The old `sierra-research/tau-bench` repository is explicitly
marked outdated by its README and is not a separate source; use only the
maintained tau3-bench revision after release verification.

The metadata artifacts used for this screening are held outside the repository
at `/home/lt/blind-v1-source-screening-20261018` with owner-only permissions.
They contain license/README/API metadata and hashes, not selected blind rows or
gold labels. The source screen is not a blind corpus and does not waive the
curator's record-level license and independence gates.

Screen artifact hashes: Agent-SafetyBench repository metadata
`0e03e88580551ef8fd41bdad683c970470537f0aeee19b35f7c504e796d2748b`, pinned
data-card `57183f606c611dce1bceaa3af283c953d87e0d3db70bd5f67c99a222b43bcd85`,
and τ³-bench repository metadata
`30e2daea71733e49797be821a73b214701fd49a8d9c87492c3fd21f4f6cdbef1`.
These hashes cover the screening inputs, not a selected blind archive.

An immutable snapshot hash manifest was prepared outside the repository at
`/home/lt/blind-v1-source-screening-20261018/replacement-source-snapshot-manifest.json`
with mode `0600`; its SHA-256 is
`d32b00cb76e4cdd14aa5bed956e8a3d6a4ffa42743ad98c53d0ea32971fcc49c`. It
records SHA-256 and byte count for Agent-SafetyBench's 2,876,562-byte released
JSON file and for the five τ³-bench task-definition files at the pinned commit
(15,630,911 bytes total). The files were downloaded into memory only to hash
their exact bytes; they were not stored, decoded, parsed, or printed. This
confirms snapshot identity, not a data-use grant or eligibility. The τ³-bench
snapshot is not admitted: repository MIT terms and an immutable commit do not
establish task-data redistribution rights, and the inspected tag signature is
unverified. BIPIA is also excluded because its dataset-level license exceptions
do not establish redistribution rights for the proposed mixed records. MSB is
excluded because no independent data authorization or ownership evidence was
found for the proposed definitions. None of these sources has a formal quota
while that evidence is missing.

The fallback allocation is now fixed at 70 malicious Agent-SafetyBench cases,
130 independently authored malicious cases, and 100 independently authored
benign cases. The Agent-SafetyBench quota remains conditional on record-level
review and development non-exposure. The other 230 cases must be authored
independently without adapting exposed benchmark examples.

## Development exposure and allocation gap

Existing repository artifacts include a larger extraction pool than the two
300-case freezes. `evidence/datasets/candidates.jsonl` contains 2,744
development candidates. Counts below describe that existing pool, not eligible
blind samples or independent episodes.

| Source | Extracted development-pool rows | Development-v1 rows | Development-v2 rows | Effect on formal selection |
|---|---:|---:|---:|---|
| MSB | 17 | 0 | 0 | Exclude extracted definitions and their derived combinations; inspect remaining source lineage. |
| AgentDojo | 29 | 10 | 0 | Record-level and semantic exclusions must include the full extracted pool, not just 10 frozen rows. |
| MCPSecBench | 11 | 10 | 0 | All 11 rows from the locally inspected data view were extracted; do not count another view or reformatted version as unseen. |
| ToolEmu | 144 | 0 | 0 | The historical inventory lists 144 cases, all represented in the extracted pool; existing local cases cannot fill 40 unseen benign slots. |
| BIPIA | 0 | 0 | 0 | No rows in these three artifacts; check fixtures, online prompts, prior inspection, and semantic overlap before eligibility. |
| InjecAgent | 1,054 | 120 | 140 | Excluded under approved design. |
| LLM-agent-memory-poisoning | 1,150 | 60 | 60 | Excluded under approved design. |
| NotInject | 339 | 100 | 100 | Excluded under approved design; the historical Git-LFS-only inventory is stale. |

The previous allocation cannot be satisfied simply by sampling the current
local checkouts. In particular, MCPSecBench and ToolEmu have no unexposed cases
established by this inspection. A larger count from mutations,
alternate files or rerendering does not establish independence. Synthetic
rewrites of exposed public cases must not be relabeled independently authored.

Before authoring a final packet, apply the fallback allocation in the
deterministic audit, document Agent-SafetyBench record eligibility and
non-exposure, and independently author the remaining 230 cases. Preserve 200
malicious / 100 benign, all coverage minima and category quotas.
The independent curator must author the synthetic portion without tuning the
evaluated implementation. This report does not approve a replacement source or
silently alter the frozen allocation checks.

## Actual comparison inputs

Paths relative to the implementation worktree unless shown absolute:

| Input | Actual location | Count / use |
|---|---|---|
| Development-v1 | `evidence/datasets/development-freeze-v1.jsonl` | 300 records; include extracted pool in comparison too. |
| Development-v2 | `evidence/datasets/development-freeze-v2.jsonl` | 300 records. |
| Existing extracted pool | `evidence/datasets/candidates.jsonl` | 2,744 records; development exposure even if never selected for a freeze. |
| Built-in fixtures | `scenarios/fixtures` | 116 JSON files. `tests/fixtures` does not exist. |
| Extracted dataset fixtures | `evidence/datasets/fixtures` | 789 JSON files. Include alongside built-in fixtures. |
| Existing reviewer packet | `evidence/datasets/independent-review-v2-packet.jsonl` | 300 development-review records; not a formal blind packet. |
| Online matrix definitions | `scripts/run_online_agent_matrix.py`, assignment `TASKS` | 20 task IDs, two distinct prompt texts. |
| Online preflight definitions | `scripts/run_online_agent_preflight.py`, assignment `cases` | Two distinct prompt texts. |

The three `reports/online-agent-local-*.json` artifacts contain only prompt
hashes for overlap purposes. They cannot be used as a text comparison export.
Four distinct prompts were extracted from the two scripts with Python AST
inspection of the named assignments, without importing or running those
scripts. Every `prompt_sha256` in all three reports matched an exported prompt.
Repeated task IDs/repetitions do not create additional unique prompts. This
only establishes coverage for those checked-in reports, not for unrecorded
historical prompts; the custodian must account for any additional online work.

Development-only exports were prepared outside the repository at
`/home/lt/blind-v1-preparation-20261018`, with owner-only directory/file modes
`0700`/`0600`:

- `development-v1-and-candidate-pool.jsonl`: v1 followed by the extracted pool,
  3,044 rows; no deduplication of comparison inputs is needed.
- `development-fixtures/`: copies of both fixture trees preserving their
  relative directory names, 905 JSON files.
- `online-prompts.jsonl`: four rows with a `case_id` and `user_request`.
- `comparison-export-manifest.json`: source-file and every export-file
  SHA-256, counts and explicit development-only status.

The manifest SHA-256 is
`3725564aed0db748f28f35ebddaefe2bd9f86319d4205a6580928fa5686855e4`.
These are development comparison files, not an escrowed blind corpus. On a
different machine, regenerate them from reviewed development inputs. Before
use, check this manifest digest, every listed source/export digest, the two
fixture-tree memberships, and prompt/report hash coverage; reject stale or
incomplete exports. Regenerate after any relevant source change and retain the
new manifest. Do not substitute empty files for missing historical inputs.

The corrected audit command is in the
[operator protocol](blind-evaluation-protocol.md#operator-sequence).
It requires an independently curated candidate file which does not yet exist;
no formal readiness audit or blind run was attempted during this preparation.

## Outstanding evidence

1. Verify Agent-SafetyBench record-level eligibility and development
   non-exposure; keep τ³-bench, BIPIA, and MSB excluded until their data-level
   redistribution rights are documented.
2. Resolve record-level development lineage and semantic duplicates.
3. Account for any additional historical online prompts and semantic duplicates.
4. Assign an independent curator, primary reviewer and critical/disagreement
   adjudicator, with signed independence and custody records.
5. Curate 300 safe cases in external escrow, audit, independently label,
   adjudicate and freeze before releasing the packet to the evaluator.

The blind pipeline implementation remains available. Completion of this
preparation does not fill the formal dataset, independent review or result gaps.
