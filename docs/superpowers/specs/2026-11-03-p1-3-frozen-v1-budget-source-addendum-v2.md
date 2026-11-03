# P1-3 frozen-v1 cumulative budget addendum v2

Status: owner approved in-session on 2026-11-03: “批准2000万tokens 可以继续”.
This supersedes the sealed-ledger/no-use authorization in the previous budget
source addendum. The owner corrected that the same key had in fact been used
since the prior run; the no-use attestation is false and must not be used.

The owner supplied a same-key console total of **4,243,543** at
`2026-11-03T14:12:02+08:00`. At that observation the authorized cumulative key
ceiling of **20,000,000** left **15,756,457**. This reading has expired for
preflight/run admission; obtain a new console observation within ten minutes
of execution. The private baseline records the observed total, its timestamp,
and source `provider_console_same_key`. Requests reserve against this
cumulative limit; unknown usage retains the reservation and stops further
calls.

This approval changes the operational cumulative key-spend ceiling only. The
approved frozen v0.4 protocol, source-signal contract, frozen labels, seed,
430 x 2 schedule, no-canary/no-retry behavior, and thresholds v4 bytes remain
unchanged. In particular, T10 stays at 5,000,000 measured tokens for this
run. The scorer's `tokens_total` excludes prior key usage and includes only
run records. If the run exceeds T10 but remains below the cumulative
20,000,000 cap, it may complete and must score `fail` at T10; do not modify the
threshold or conceal the result.

Runtime and host accounting both enforce the 20,000,000 cumulative ceiling.
The runtime image and authorization manifest bind both values distinctly.
This addendum authorizes only the already approved single 430 x 2 run; it does
not authorize a canary, retry, second run, provider/model change, data export,
production traffic, or branch merge. A later run requires a new explicit
authorization and fresh usage baseline.
