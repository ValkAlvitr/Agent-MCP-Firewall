# GitHub Issue Result Quarantine Design

**Date:** 2026-11-30  
**Status:** Design approved by user; awaiting spec review before implementation planning.

## Problem

The read-only GitHub MCP `search_issues` call was allowed and completed at the backend, but its approximately 106 KB result contained URL-decoded strings matching credential-access and private-URL detectors. TraceGuard withheld the entire response. The result also contained security-advisory and code-example context, so the detector hit does not establish that every issue or the complete search result is malicious. Whole-response withholding can hide unrelated safe issues.

The current security boundary remains fail-closed. This design isolates risky issue records while preserving safe records only when the response is parsed and validated against a known result shape.

## Goals

- Let the Agent receive independently scanned, safe issue records from an otherwise mixed `search_issues` result.
- Keep any issue record that triggers the existing high-risk result detectors out of the Agent context.
- Preserve the original call-time decision, backend execution status, result delivery status, detection categories, and withheld count as distinct audit facts.
- Keep the current whole-response withholding behavior whenever safe issue-level separation cannot be proven.
- Limit the new behavior to the pinned GitHub Issues MCP `search_issues` response shape. Other tools and MCP servers retain current result handling.

## Non-goals

- Do not lower detector severity, bypass detection, or return a flagged issue with only selected suspicious strings removed.
- Do not infer that a detector hit proves a repository or issue author acted maliciously.
- Do not change GitHub write permissions, token scopes, tool allowlists, or call-time authorization.
- Do not retain or display withheld raw issue bodies in audit records or the console.
- Do not generalize structured partial delivery to arbitrary JSON/text MCP outputs in this change.

## Proposed behavior

The result inspector receives the backend response after the normal call-time guard and backend execution. For the exact GitHub `search_issues` tool identity, it may select issue-level isolation only when all of these checks pass:

1. The server identity matches the configured GitHub Issues MCP target and the tool name is exactly `search_issues`.
2. The tool response contains the known JSON result envelope and an issue collection whose entries are individually representable as JSON objects.
3. The response is complete and within the existing scan budget; no truncation, malformed JSON, duplicate/missing item boundaries, or unsupported envelope fields make the item mapping ambiguous.
4. Every issue record is independently scanned using the same normalization, URL-decoding, detector set, trust level, and scan limits used by the current result scanner.

When those checks pass, TraceGuard constructs a response with the original envelope and only the independently clean issue records. A flagged record is omitted in full; its fields and body are never partially edited or passed to the Agent. Safe pagination and aggregate metadata are preserved only if the response schema defines their relationship to the filtered records; otherwise the adapter updates only the documented count and marks pagination as incomplete. The response includes content-free metadata describing that filtering occurred and the count of omitted records.

If parsing or item-to-record mapping fails, or any part of the scan is truncated or unavailable, TraceGuard withholds the entire result as it does today. The fallback must not return the original response after an isolation failure.

## Decisions and audit semantics

Audit must distinguish:

- **Call guard:** the `search_issues` call was allowed.
- **Backend execution:** the GitHub MCP completed the read.
- **Result delivery:** `delivered`, `partially_withheld`, or `withheld`.
- **Result inspection:** scan completeness, number of issue records examined, number withheld, detector categories, and response digest.

Only counts, categories, stable non-sensitive hashes, and existing trace identifiers may be recorded. The audit must not store raw issue bodies or the removed issue content. The Runtime Trace must link the result scan node to the tool call and to the result-delivery node. Safety Posture must show the call as an allowed read with a separately visible partial-result withholding state.

## Error handling

- MCP backend errors preserve their existing behavior and are not treated as successful partial scans.
- JSON parse failure, unsupported server version/schema, invalid record types, duplicate item identity, scan failure, or response truncation causes full-result withholding.
- Empty results are delivered as empty only after the known envelope validates.
- A response with all records flagged is recorded as `withheld`, with zero records delivered.
- A mixed response is `partially_withheld`; the backend still records one completed read.
- A benign response is `delivered`; the backend records one completed read and zero quarantined records.
- No automatic retry is introduced.

## Validation plan

Before implementation, capture a fresh redacted structural sample from the official GitHub MCP and pin the exact response envelope and item identity fields in tests. Tests must cover:

- Mixed result: safe issue survives; issue containing credential-access and private-URL examples is omitted whole.
- Benign security-advisory prose and quoted examples: isolation follows detector evidence and context, with no claim that content is malicious.
- All records flagged: no record is exposed; delivery is `withheld`.
- Malformed JSON, unsupported envelope/version, truncated output, and scanner failure: full-result fail-closed behavior.
- Call-time `allow` remains distinct from backend completion and result-delivery disposition.
- Audit and API output contain counts/categories/hashes but no raw or withheld issue body.
- Existing filesystem, Memory, Fetch, SQLite, generic MCP result-scan, and GitHub read-only tests remain unchanged in behavior.
- A live read-only GitHub rerun verifies backend completion, safe-record delivery, withheld-record count, Trace linkage, and UI display. The report must retain the exact package version/digest, tool schema hash, source hashes, and read-only credential provenance without exposing the token.

## Alternatives considered

1. **Keep whole-response withholding and improve the explanation.** Safest and simplest, but does not preserve unrelated safe search results.
2. **Generic content-block isolation for every MCP result.** Does not help when a GitHub search response is one JSON text block and broadens attack surface across all servers.
3. **GitHub `search_issues` issue-level quarantine with whole-response fallback.** Recommended: narrowly scoped to the observed mixed-result problem, retains existing detectors, and fails closed whenever item boundaries are uncertain.

## Self-review

- Scope is limited to one read-only tool and one validated response schema.
- Every ambiguity and scanner failure falls back to current whole-result withholding.
- The design separates “detector matched dangerous example” from “source author was malicious.”
- No issue body or credential value is stored or exposed by the proposed audit fields.
- The implementation must verify the response schema from a new live structural sample before enabling issue-level delivery.
