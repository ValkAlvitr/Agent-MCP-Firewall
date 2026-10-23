# P0-3 Product Build, Release, and Deployment Design

Date: 2026-10-23
Status: Design approved by the user for documentation and implementation planning.
Scope: `product/baseline-v0`, current product source baseline.

## Goal

Give maintainers a repeatable way to install dependencies, run the required checks, build and identify a TraceGuard image, and deploy the product with safe defaults. Operators must be able to identify exactly which source, Python dependencies, container base, policy, and image produced a deployment.

## Current state

- `pyproject.toml` uses version ranges and has no generated dependency lock file.
- The root `Dockerfile` starts from the floating tag `python:3.11-slim` and installs the project directly with pip.
- `docker-compose.yml` defines the product gateway, control plane, worker, databases, and a profile-gated Qdrant service. It has no release metadata command or separate named demo profile file.
- There is no checked-in CI workflow. `uv` and Docker Buildx are available in the current development environment, but no Git remote or CI provider is configured in this checkout.
- The P0-2 full run has a dated six-failure baseline with no unexplained failure. Targeted follow-up covered the packet-path and documentation assertions, and repeatable archive generation; integration checks ran separately with PostgreSQL, Qdrant, and the local demo gateway. The full suite has not been rerun after those follow-ups.

## Design

### Dependency and image provenance

Use `uv` to produce a committed `uv.lock` from the existing `pyproject.toml` dependency declarations. Keep the declared compatibility ranges as maintainer intent; install exact locked resolutions in local release builds and CI. The container uses a Python base image pinned by digest, updated deliberately through review. The release build records the Git commit, source tree, Python lock digest, base image digest, policy file digest, and resulting image digest in machine-readable evidence and OCI labels. The image is built locally and is not pushed by CI in this phase.

### Required and optional checks

Add one repository script as the stable CI entry point. Its required lane runs the existing required core regression files, credential/secret scanning, and a runtime image build plus smoke check. An optional integration lane runs PostgreSQL and Qdrant checks only when those services are explicitly provisioned, and reports their status independently. A required failure prevents release evidence from being marked ready; a skipped optional service check is visible and cannot be represented as passed. Historical contest archive checks remain present and separately classified.

The workflow configuration should use GitHub Actions syntax only after the repository is connected to GitHub. Until a provider is configured, the local CI entry point and its tests are provider-neutral and executable without credentials. CI must not push images, access customer data, or request external model services.

### Product and demo startup

Keep the root Compose file as the product deployment entry. Add an explicit demo Compose override or profile for demo-only changes, with no attack loop, CVE scheduler, benchmark, or model caller in the product defaults. Any demo automation remains opt-in and separate from the product image startup. Keep Qdrant opt-in unless the deployment explicitly enables it. Startup requires operator-provided secret files and must not create a personal account or embed credentials in the image.

### Operations documentation

Add Chinese deployment instructions covering Docker CLI/Compose detection, daemon access, installation of dependencies, secret file creation and permissions, certificate placement, start/health/status/log/stop commands, database and policy backup, image identification, upgrade, rollback, and diagnostic collection. Commands must avoid printing secret contents. Clearly distinguish a smoke check on the development machine from the required clean-Linux-host acceptance.

### Clean-host acceptance

The final acceptance run must occur on a clean Linux host or disposable VM with recorded OS, Docker Engine, Compose, CPU architecture, and image digests. It verifies install, start, health, stop, backup/restore, upgrade, and rollback using synthetic data. This checkout does not have a clean host available, so implementation can prepare the runbook and automated checks but cannot claim this final criterion until that environment is supplied.

## Failure handling

- Dependency resolution, tests, secret scan, image build, startup, or health failures return non-zero and preserve logs and metadata in a new dated evidence directory.
- Optional integration services report `not_run` when absent; they do not convert the release to ready.
- Missing or invalid secret/certificate paths stop startup with a diagnostic that identifies the variable or file path but never echoes secret contents.
- Upgrade rollback uses the prior immutable image digest and documented database compatibility constraints. It must stop if the schema migration is not backward compatible; it must not silently restore or overwrite production data.

## Verification

- Unit-test lockfile/provenance manifest generation and required-vs-optional lane status.
- Validate the Compose product default and demo override structurally; assert that default services do not contain attack/CVE automation or model credentials.
- Run the required core regression command, secret scan, Docker image build, and container health smoke.
- Exercise deployment commands against disposable volumes with synthetic credentials and data; verify stop and restore/rollback behavior.
- On clean-host acceptance, retain command logs, JUnit, environment versions, manifest, and image digest without secrets.

## Out of scope

- Publishing to a container registry, signing releases, production deployment, or automatic image promotion.
- Replacing the existing authorization design, changing product policy semantics, or changing historical benchmark scores.
- Claiming the existing full-regression suite is green without a fresh full run.
- Claiming clean-host acceptance from the current workstation.

## Open implementation decisions

1. Select the maintained Python base image digest for the current supported architecture and document its update process.
2. Decide whether CI runs on GitHub Actions after the repository's hosting provider is confirmed; retain the provider-neutral local entry point either way.
3. Determine which current Compose services belong in the product default based on deployment requirements; preserve the existing root Compose behavior until a tested migration is ready.
4. Review database migration compatibility before documenting rollback as supported for any release pair.
