# Defense Chain View Design

## Goal

Add a Defense Chain page to the authenticated TraceGuard demo so an operator can open a specific real-time attack event and review its recorded source, alignment, trace graph, call details, impact, and decision in one place.

## User Flow

1. The operator runs `demo/run_attack_stream.py` and waits for an evaluated attack event to appear in Security Overview.
2. The operator opens that event and selects “查看完整链路”.
3. The app navigates to the new “防御链路” menu item with the selected event as context.
4. The page presents evidence for that event only: source attribution, intent-plan-tool alignment, the trace DAG, chronological sequence, tool arguments and execution state, impact scope, and a concise conclusion.

## Data and Rendering

- Use the selected `controlled_attack_runs` record already returned by `/api/controlled-attacks`; model-mode records persist their Trace under `evidence.trace`.
- Keep the event ID and trace ID as the selection key while navigating. Do not choose an alignment example by category or rotate through the static alignment demo on this page.
- Render intent, plan, alignment findings, source nodes, detections and serialized evidence spans, tool calls, policy matches, decisions, and execution-result nodes from the selected Trace.
- Reuse the existing provenance graph styling and positioning logic where practical, with an event-scoped graph and a matching chronological sequence. Preserve graph edge direction and include only relationships whose endpoints exist in the selected Trace.
- Show Agent, child Agent, MCP, filesystem, network, Git, or credential-store nodes and targets only when the selected evidence records them. Distinguish attempted targets from completed effects.
- A blocked call has no backend return. Show “阻断前未执行 / 无真实返回”; only render a return payload when an actual `tool_result` node exists.
- Preserve current audit redaction. Display token offsets, tokenizer, source identity/trust, and evidence hash as recorded; do not reconstruct missing source text or expose redacted secrets.
- If the event has no Trace, an incomplete Trace, or no evaluated attack call, explain that state and avoid presenting unrelated acceptance/demo data as its chain.

## Navigation and Page State

- Add “防御链路” as a first-level navigation item and register its page title and renderer.
- Add “查看完整链路” to the event detail drawer for eligible controlled attack events. The action stores the selected event and navigates to the Defense Chain page.
- Direct navigation without a selected event shows a useful empty state. Selection must remain scoped to the clicked row even when multiple events share an attack category or trace shape.

## Conclusion

The page derives its conclusion from the selected record's actual decision, detections, alignment, policy matches, and execution status. It must distinguish a blocked attempted operation from a completed effect and a model turn that produced no evaluable attack. No synthetic Agent/MCP nodes, tool results, or impact claims are added.

## Verification

- Cover controlled-attack API records with a full Trace and records without a Trace.
- Cover event detail navigation with the exact selected event ID and correct page context.
- Cover dynamic alignment and graph rendering from a selected Trace, including empty/incomplete data states.
- Cover blocked execution with zero backend calls and no fabricated tool result.
- Run focused `test_attack_stream.py` and `test_demo_auth.py` coverage, plus relevant frontend script checks and an authenticated browser smoke test at desktop and mobile widths.

## Scope

This change is limited to the authenticated demo navigation and event review flow, its required data adaptation, and focused tests. It does not change runtime policy decisions, controlled attack generation, acceptance evidence, or the existing static “04 MCP / 子 Agent 溯源” page semantics.
