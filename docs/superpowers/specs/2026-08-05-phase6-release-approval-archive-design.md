# Phase 6 Release Approval Archive Design

## Goal

Create a project-local, reviewable release approval archive for the completed
Phase 6 qualification without copying credentials, private contacts, TLS
material, runtime data, or unapproved diagnostic output into version control.

## Archive Layout

The archive lives at `reports/release-qualification-<commit>/`. It contains a
human-readable `README.md`, a machine-readable `MANIFEST.json`, and copies of
the frozen Phase 6 status and formal capacity reports. The manifest records
the source commit, the selected local image digest, the Compose configuration
hash, an evidence inventory, SHA-256 values, and the qualification scope.

The report copies make the approval package self-contained. Their source paths
and hashes remain in the manifest so an approver can compare the copies with
their tracked originals.

## Boundaries And Approval

The archive applies only to the documented qualification host and its pinned
image. It is not a production deployment authorization. A later deployment
must record its target environment, a matching or renewed image qualification,
an authorized window, and approval outside this repository.

The archive must not include secret files, token-like values, passwords,
HMACs, raw DSNs, private certificate/key data, runtime database state, or the
restricted operator approval/contact document. The README points to the
external approval process without identifying people or reproducing contacts.

## Verification

Generation will use tracked frozen reports only. Verification recalculates
every manifest SHA-256, rejects names that match secret/runtime exclusions,
confirms the status report remains `passed` with `release_ready: true`, and
checks the capacity report retains all four successful threshold criteria.
