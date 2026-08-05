# Phase 6 Release Approval Archive Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Create a self-contained, project-local approval archive bound to frozen Phase 6 qualification evidence and the qualified image identity.

**Architecture:** A release-specific `reports/` directory contains redacted report copies, a JSON manifest, and approval notes. A generator derives hashes only from explicit non-secret inputs and tracked evidence. An independent verifier recalculates hashes and validates release gates and exclusions.

**Tech Stack:** Python standard library, JSON, SHA-256, Git, Docker Compose.

---

## File Structure

- Create: `scripts/create_phase6_release_archive.py` - generate evidence copies, manifest, and notes.
- Create: `scripts/verify_phase6_release_archive.py` - validate the archive without secret inputs.
- Create: `tests/test_phase6_release_archive.py` - generation and tamper-rejection coverage.
- Create: `reports/release-qualification-${SOURCE_COMMIT}/` - committed project-local approval archive, where `SOURCE_COMMIT=$(git rev-parse HEAD)` is captured before generation.

### Task 1: Add a tested archive generator

**Files:**
- Create: `tests/test_phase6_release_archive.py`
- Create: `scripts/create_phase6_release_archive.py`

- [ ] **Step 1: Write the failing archive structure test**

```python
subprocess.run([
    sys.executable, "scripts/create_phase6_release_archive.py",
    "--source-commit", "a" * 40,
    "--image-digest", "sha256:" + "b" * 64,
    "--compose-sha256", "c" * 64,
    "--out", str(archive),
    "--status-report", str(status),
    "--capacity-report", str(capacity),
], check=True)
manifest = json.loads((archive / "MANIFEST.json").read_text())
self.assertEqual(manifest["source_commit"], "a" * 40)
self.assertTrue((archive / "evidence" / "gateway-capacity.json").is_file())
```

- [ ] **Step 2: Confirm the test fails before implementation**

Run: `python -m unittest tests.test_phase6_release_archive.Phase6ReleaseArchiveTests.test_generator_writes_manifest_and_frozen_evidence -v`

Expected: FAIL because the generator is absent.

- [ ] **Step 3: Implement the minimal generator**

```python
def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()

# Validate source reports, copy them under evidence/, then write README.md and
# MANIFEST.json with explicit source, image, Compose, and evidence identities.
```

- [ ] **Step 4: Confirm the generator test passes**

Run: `python -m unittest tests.test_phase6_release_archive.Phase6ReleaseArchiveTests.test_generator_writes_manifest_and_frozen_evidence -v`

Expected: PASS.

- [ ] **Step 5: Commit the generator and test**

Run: `git add scripts/create_phase6_release_archive.py tests/test_phase6_release_archive.py && git commit -m "feat: generate phase6 release approval archive"`

### Task 2: Add an independent verifier

**Files:**
- Modify: `tests/test_phase6_release_archive.py`
- Create: `scripts/verify_phase6_release_archive.py`

- [ ] **Step 1: Write a failing tamper-rejection test**

```python
valid = subprocess.run([sys.executable, "scripts/verify_phase6_release_archive.py", str(archive)])
self.assertEqual(valid.returncode, 0)
(archive / "evidence" / "gateway-capacity.json").write_text("{}\n")
altered = subprocess.run([sys.executable, "scripts/verify_phase6_release_archive.py", str(archive)], capture_output=True, text=True)
self.assertNotEqual(altered.returncode, 0)
self.assertIn("sha256 mismatch", altered.stderr)
```

- [ ] **Step 2: Confirm the test fails before implementation**

Run: `python -m unittest tests.test_phase6_release_archive.Phase6ReleaseArchiveTests.test_verifier_rejects_altered_evidence -v`

Expected: FAIL because the verifier is absent.

- [ ] **Step 3: Implement the verifier**

```python
FORBIDDEN_NAMES = (".env", "password", "token", "secret", "privkey", ".db", ".sqlite")

# Require README.md, MANIFEST.json, and the two copied reports; reject symlinks
# and forbidden names; recalculate manifest SHA-256 values; require status
# passed/release_ready and all four capacity criteria to be true.
```

- [ ] **Step 4: Confirm all archive tests pass**

Run: `python -m unittest tests.test_phase6_release_archive -v`

Expected: PASS.

- [ ] **Step 5: Commit verifier and tests**

Run: `git add scripts/verify_phase6_release_archive.py tests/test_phase6_release_archive.py && git commit -m "test: verify phase6 release approval archive"`

### Task 3: Generate the qualification-host approval archive

**Files:**
- Create: `reports/release-qualification-${SOURCE_COMMIT}/README.md`
- Create: `reports/release-qualification-${SOURCE_COMMIT}/MANIFEST.json`
- Create: `reports/release-qualification-${SOURCE_COMMIT}/evidence/phase6-qualification-status.json`
- Create: `reports/release-qualification-${SOURCE_COMMIT}/evidence/gateway-capacity.json`

- [ ] **Step 1: Obtain non-secret runtime identity**

Run: `SOURCE_COMMIT=$(git rev-parse HEAD); docker image inspect traceguard-requal-scaled-clean-traceguard-gateway-1 --format '{{.Id}}'; sha256sum docker-compose.yml`

Expected: one image ID and one 64-character Compose SHA-256. Environment values are not printed or included.

- [ ] **Step 2: Generate the archive from frozen reports**

Run: `SOURCE_COMMIT=$(git rev-parse HEAD); IMAGE_ID=$(docker image inspect traceguard-requal-scaled-clean-traceguard-gateway-1 --format '{{.Id}}'); python scripts/create_phase6_release_archive.py --source-commit "$SOURCE_COMMIT" --image-digest "$IMAGE_ID" --compose-sha256 "$(sha256sum docker-compose.yml | awk '{print $1}')" --status-report reports/phase6-qualification-status.json --capacity-report reports/gateway-capacity.json --out "reports/release-qualification-$SOURCE_COMMIT"`

Expected: zero exit and the required archive members.

- [ ] **Step 3: Verify the generated archive independently**

Run: `python scripts/verify_phase6_release_archive.py "reports/release-qualification-$(git rev-parse HEAD)"`

Expected: zero exit after structure, checksum, criterion, and exclusion checks.

- [ ] **Step 4: Commit the approval archive**

Run: `git add "reports/release-qualification-$SOURCE_COMMIT" && git commit -m "docs: add phase6 release approval archive"`
