# Judge Showcase Authentication Regression Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Restore the offline judge showcase setup flow by authenticating its temporary Console server.

**Architecture:** Keep authentication entirely inside the showcase's temporary in-process server. The script bootstraps a deterministic local admin, logs in, and attaches the resulting bearer token to protected requests; a subprocess regression test validates the complete script boundary.

**Tech Stack:** Bash, Python 3.10+, `unittest`, `traceguard.server` and local SQLite.

---

### Task 1: Add the failing showcase regression test

**Files:**
- Modify: `tests/test_submission_docs.py`

- [ ] **Step 1: Add a test for the actual showcase script**

Add a `unittest` method in the existing submission documentation test class:

```python
def test_judge_showcase_setup_flow_is_authenticated(self):
    completed = subprocess.run(
        ["bash", "demo/scripts/18_judge_showcase.sh"],
        cwd=Path(__file__).resolve().parents[1],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    self.assertEqual(completed.returncode, 0, completed.stdout)
    self.assertIn('"ready_after_install": true', completed.stdout)
    self.assertNotIn("HTTP Error 503", completed.stdout)
```

Ensure the test module imports `subprocess` if it does not already.

- [ ] **Step 2: Run the focused test and verify the expected failure**

Run:

```bash
python -m unittest tests.test_submission_docs.SubmissionDocumentationTests.test_judge_showcase_setup_flow_is_authenticated -v
```

Expected result: FAIL because the current script's setup request receives
`HTTP Error 503: Service Unavailable` from the unconfigured authenticated
server.

### Task 2: Authenticate the judge showcase setup section

**Files:**
- Modify: `demo/scripts/18_judge_showcase.sh`

- [ ] **Step 1: Add request header support and login helper**

In the embedded Python section, make `request` and `request_allow_error`
accept an optional bearer token and add a login helper that POSTs
`/api/auth/login` with `admin` and `demo-judge-showcase-password`.

- [ ] **Step 2: Bootstrap the temporary server**

Change the `_make_handler` call to pass:

```python
auth_bootstrap_username="admin",
auth_bootstrap_password="demo-judge-showcase-password",
```

Immediately after constructing `base_url`, log in and store the returned
`token` locally.

- [ ] **Step 3: Pass the token to every protected setup request**

Pass the token to `/api/setup/status`, install, verify, restore, and report
requests. Keep the deliberately failing diagnostic requests authenticated so
they continue testing their intended validation paths instead of auth setup.

- [ ] **Step 4: Run the focused test and verify it passes**

Run the focused command from Task 1. Expected result: PASS.

### Task 3: Run broader verification

**Files:**
- None.

- [ ] **Step 1: Run the full unit suite**

Run:

```bash
python -m unittest discover -s tests -v
```

Expected result: exit status 0 and all tests passing.

- [ ] **Step 2: Run the complete offline check runner**

Run:

```bash
bash run_checks.sh
```

Expected result: the previous setup-wizard `503` is absent. Record any
different remaining failure without attributing it to this change.
