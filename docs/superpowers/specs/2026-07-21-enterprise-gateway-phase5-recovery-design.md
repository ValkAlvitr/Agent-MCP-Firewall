# Enterprise Gateway Productization Phase 5 Recovery Design

## Goal

Provide explicit backup, restore, migration, upgrade, and rollback primitives
for the single-organization Compose deployment. Recovery operations must be
verifiable, idempotent where possible, and fail closed on ambiguity.

## Backup Contract

Backups are created through an allowlisted adapter, written atomically to an
owned directory, hashed with SHA-256, and accompanied by a safe manifest. The
manifest records schema version, creation time, byte count, digest, and
credential-free source metadata. Retention is bounded by generation count and
age.

## Restore Contract

Restore validates the manifest, digest, artifact path ownership, and target
compatibility before mutation. Restore into a temporary target is preferred;
the target is replaced only after verification. Existing data is preserved as a
rollback snapshot until post-restore health checks pass.

## Upgrade And Rollback

Upgrade performs preflight, backup, immutable migration application, service
replacement, and health verification. It never silently downgrades schema. A
failed replacement rolls back the service image/configuration while preserving
the newer schema and records a bounded failure code.

## Acceptance

Tests must cover deterministic manifests, tamper rejection, path traversal
rejection, restore atomicity, migration mismatch, failed health rollback, and
absence of credentials/raw policy data from artifacts.
