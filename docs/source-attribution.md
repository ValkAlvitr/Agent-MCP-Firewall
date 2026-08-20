# Source Attribution

## Scope And Schema

TraceGuard source attribution records use four versioned JSON contracts:

- `source_artifact.v1` records source identity, trust, content SHA-256, UTF-8 byte length, Unicode character length, and storage mode.
- `normalization_map.v1` records normalized text, original-coordinate mappings, transform names, and tokenizer identity.
- `evidence_span.v1` records raw byte/character ranges, normalized range, token range, evidence SHA-256, match type, confidence, status, and transforms.
- `source_attribution_qualification.v1` records fixture-wide attribution checks without embedding source content or detector evidence.

The current qualification artifact is `reports/source-attribution-qualification.json`. It covers 116 scenarios (51 benign + 65 attack scenarios): 36 applicable source-detection cases with 104 available spans and 80 explicitly non-applicable cases. Applicable cases contain zero unavailable spans.

## Coordinates

Raw coordinates use half-open ranges. `raw_byte_start` and `raw_byte_end` count UTF-8 bytes; `raw_char_start` and `raw_char_end` count Python Unicode characters. These are the stable primary coordinates.

`token_start` and `token_end` are secondary half-open coordinates. They always identify tokenizer `traceguard_unicode_words_v1`, which deterministically separates Unicode word runs and punctuation. These token coordinates are not represented as model-provider-native tokens.

## Transforms

Mapped detection views preserve the parent raw range through:

- NFKC normalization;
- zero-width and directional-control removal;
- URL percent decoding;
- whitespace normalization;
- lowercase, comment-marker, and compact matching;
- Base64 decoding.

A Base64 decoded character maps to the complete encoded parent token. A compact character maps to its retained original character. A normalization expansion can exceed the raw character length without invalidating the raw source range. A mapping failure does not suppress its detection; the detection remains active with `span_status=unavailable` and fails the attribution qualification gate.

## Storage

- `synthetic_full`: only safe, committed competition fixtures may retain source content for report and Console highlighting.
- `redacted`: the production default; stores hashes, lengths, offsets, tokenizer, and transform provenance while replacing evidence content with `[REDACTED]`.
- `hash_only`: stores no source or evidence text.

Real credentials, private keys, customer content, personal contacts, DSNs, and access tokens must not be added to fixtures or reports. Static report and Console highlighting is enabled only for `synthetic_full`.

## Qualification

Run the deterministic fixture qualification from the repository root:

```bash
python scripts/run_source_attribution_qualification.py \
  --out reports/source-attribution-qualification.json
```

The command exits non-zero unless all applicable spans are in bounds, evidence hashes recompute, transform chains are recognized, high-risk instruction taints retain their originating span, production output is content-free, and the unavailable applicable-span count is zero.

Non-allow scenarios with no text detection are recorded as `tool_only_no_source_detection`. Benign scenarios with no text detection are recorded as `no_source_detection_expected`. Neither classification is counted as an attribution pass.

## Capacity

The 4,096-character mapped-view regression requires process CPU-time P95 below the 30 ms Gateway latency budget. This isolates mapper CPU regressions from host scheduling noise and does not replace end-to-end measurement:

```bash
python -m unittest tests.test_source_attribution_performance -v
```

After building and deploying the source-attribution commit to an isolated Gateway, run a new smoke without replacing frozen Phase 6 evidence:

```bash
python3 loadtest/run_capacity.py \
  --base-url https://127.0.0.1:8443 \
  --insecure \
  --sessions 50 \
  --rps 20 \
  --warmup-seconds 10 \
  --duration-seconds 30 \
  --out reports/gateway-capacity-source-attribution-smoke.json
```

Only after the changed-build smoke passes may the formal 50-session, 200-RPS, 120-second warm-up, 900-second measurement run write `reports/gateway-capacity-source-attribution.json`.

The gates remain `P95 < 30 ms`, `P99 < 75 ms`, and `error_rate < 0.001`, with target RPS sustained. The frozen `reports/gateway-capacity.json` and `reports/phase6-qualification-status.json` are not replaced by these changed-build artifacts.

The source-attribution code has not yet been deployed into the currently running qualification Compose project, so this branch does not claim a changed-build Gateway capacity smoke or formal capacity pass.

## Limitations

- `traceguard_unicode_words_v1` is deterministic and reproducible but is not a vendor model tokenizer.
- A source-free policy decision has no text span and remains explicitly non-applicable.
- An unavailable mapping keeps its detection and enforcement decision but fails source-attribution qualification.
- Content concatenation across separately identified sources is not represented as one artificial contiguous raw range; each source retains its own span.
