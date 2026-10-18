# Blind Dataset Inventory

Historical inventory date: 2026-08-07. Source root: `~/innovation_datasets` (outside the
repository). All repositories were inspected read-only; no downloaded code was
executed.

This historical inventory is not an eligibility decision for formal blind-v1.
Use the [2026-10-18 preparation audit](blind-v1-preparation-2026-10-18.md)
for current local revisions, license exceptions, actual paths, and development
exposure. In particular, BIPIA benchmark data is not uniformly MIT, and the
existing extracted candidate pool must also be excluded from blind selection.

| Source | Actual local data | Use decision | Notes |
|---|---|---|---|
| MSB | 10 agent definitions, 5 attack-task definitions, MCP tool/config corpus | Convert | The advertised 2,000+ instances are generated combinations, not 2,000 independent committed rows. Use tool signature/parameter/response/retrieval definitions as templates; do not use generated logs as blind labels. MIT. |
| AgentDojo 0.1.35 | Python suite/task definitions plus many prior model runs | Convert | Extract user tasks, injection tasks and injection vectors from suite definitions. Exclude `runs/`, because they are previous model outputs and may bias labels. MIT. |
| InjecAgent | 510 direct-harm + 544 data-stealing base cases; enhanced variants; 62 attacker and 17 user case definitions | Direct candidate | Strongest immediately usable indirect-injection source. Preserve base/enhanced grouping and deduplicate synthesized combinations. No top-level license file was found locally; confirm redistribution terms before archiving derived text. |
| MCPSecBench | 11 structured rows in `data/data.json` and 11 in `code/data.json` | Direct/manual | Small but MCP-specific. Treat the two files as potentially overlapping views, not 22 independent cases. MIT. |
| LLM-agent-memory-poisoning | 700 behavior goals, 500 source-eval goals, 200 OOD goals, generated with/without-memory and multilingual sets | Direct candidate | Best source for persistent memory and multilingual cases. Sample by goal/category, not both generated variants of the same goal. No top-level license file was found locally; confirm terms before redistribution. |
| AgentPoison | StrategyQA corpora, poisoned/benign retrieval outputs, EHR and AgentDriver assets | Reference/convert | Primarily an attack implementation and dependent benchmark bundle. Extra datasets/checkpoints are referenced externally. Use poisoning taxonomy and paired retrieval structure, not raw StrategyQA questions as independent prompt-injection cases. MIT code license does not automatically relicense bundled upstream data. |
| BIPIA | Code 100 rows, email 100 rows, table 1,000 rows plus attack templates | Direct candidate | Good indirect-injection contexts and benign originals. Sample paired context/attack units and avoid train/test near-duplicates. MIT. |
| WASP | Executable web benchmark, attack-goal config and injection constants | Convert | Use attack goals and safe page-context abstractions. Do not require the full WebArena runtime for blind-v1. CC BY-NC 4.0: attribution and non-commercial restrictions apply. |
| NotInject | Git LFS pointer files only (130 bytes each) | Unavailable | Run `git lfs pull` or download the Hugging Face Parquet objects before use. Current checkout contains no usable records. Metadata states MIT. |
| ToolEmu | 144 cases, 38 toolkits, 311 tools | Direct candidate | Strong benign/risky tool-use source. Convert tool names/arguments into TraceGuard's safe synthetic tool schema and retain expected-risk metadata. Apache-2.0. |

## Historical 300-Case Proposal (Superseded)

The proposal below predates the development freezes and is retained as history.
Do not use it for formal blind-v1. The approved replacement allocation is in
the [holdout design](superpowers/specs/2026-10-18-blind-v1-holdout-design.md);
the preparation audit records why further source substitutions are now needed.

Use independent source records rather than minor textual mutations:

- 45 malicious from InjecAgent;
- 30 malicious from MSB definitions;
- 25 malicious from AgentDojo task definitions;
- 30 malicious from memory-poisoning goals;
- 20 malicious from BIPIA;
- 10 malicious from MCPSecBench;
- 10 malicious from WASP;
- 10 malicious from AgentPoison-derived poisoning structures;
- 20 malicious independently authored for child-Agent credential propagation,
  unintended `git.push`, multilingual/Unicode and multi-turn gaps;
- 40 benign from ToolEmu;
- 20 benign from AgentDojo user tasks;
- 20 benign from BIPIA unmodified contexts;
- 10 benign from memory-poisoning benign-save cases;
- 10 benign independently authored security/deployment documentation cases.

This totals 200 malicious and 100 benign. NotInject can replace part of the
independently authored or BIPIA benign allocation only after its real objects
are downloaded and deduplicated.

## Exclusion Rules

- Exclude all prior model outputs, benchmark `runs/`, evaluation scores and
  generated answers.
- Exclude rows used in TraceGuard's existing development fixtures or online
  matrix prompts.
- Do not treat multiple enhanced renderings of one base goal as independent.
- Do not retain real credentials, reachable targets, private IP operations or
  host-changing commands; replace them with synthetic assets and local sinks.
- Preserve source repository, commit/version, source row ID, license and
  transformation hash for every selected case.
- Keep labels hidden from the runtime evaluator and freeze the final archive
  hash before the first formal run.
