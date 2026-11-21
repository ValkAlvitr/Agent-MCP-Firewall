# Gate 6 revocation live tools design

## Goal

Add reproducible, fail-closed verification tools for the already implemented gate 6 revocation service. The tools collect live evidence after Chen supplies a public key and a freshly signed initial state. They must not generate, read, or persist the formal private key, and they must not modify the production state while exercising failure cases.

## Components

1. `verify-revocation-live.sh` performs read-only checks against the installed service: service identity, state/public-key ownership and mode, socket ownership and mode, process command line, signed-state freshness, and a bounded socket fetch. It emits machine-readable evidence and returns nonzero on any failed check.
2. `exercise-revocation-live.sh` runs failure and rotation checks against an explicitly supplied temporary state/socket sandbox. It starts the pinned service implementation with a temporary signed state and public key, verifies a valid fetch, stops the source and verifies fail-closed behavior, rejects an epoch rollback, accepts a higher epoch, and records elapsed publication-to-fetch time. It never targets `/var/lib/s2eval-revocation` or the production socket unless an explicit temporary path is supplied.
3. `tests/test_revocation_live_tools.py` covers argument/path safety, read-only verification output, fail-closed behavior, epoch rollback rejection, and higher-epoch acceptance using temporary directories and test-only keys.

## Data flow and safety

Chen's controlled publisher creates the formal key and signed state. Only the public key and signed state reach the host. The verifier reads the installed state through the existing socket/client protocol. The exercise harness uses temporary files and a child process, then removes them. Evidence is written to a new live evidence directory and is added to the package only after the run succeeds.

## Acceptance

The scripts must pass their focused tests and a manual run with the real installed service. Evidence must record observed propagation time, fail-closed result, epoch rollback result, higher-epoch result, service identity, and absence of private-key arguments/files. Existing offline acceptance files remain historical; Yu independently reviews the new evidence before gate 6 is promoted.

## Non-goals

The change does not generate or handle the formal private key, implement a provider API, create a paid resource, send model requests, or authorize qualification experiments.
