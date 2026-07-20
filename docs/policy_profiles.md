# Policy Profiles

TraceGuard ships with editable policy profiles:

- `policies/default.yaml`
- `policies/balanced.json`
- `policies/strict.json`

## CLI

```bash
python -m traceguard.cli policy list
python -m traceguard.cli policy export strict --out reports/strict-policy.json
python -m traceguard.cli policy save policies/custom.json --input reports/custom-policy.json
```

## Console

The Console policy panel can:

- list built-in profiles
- load a selected profile
- edit policy JSON
- save back to disk
- export the current profile as JSON
- browse version history for each profile
- diff the current config against a saved version
- roll back to a selected version

## Release Workflow

Policy changes can be staged through the local release workflow:

`draft -> in_review -> approved -> published -> rolled_back`

Developers create and submit drafts, security reviewers approve or reject them,
and administrators publish or roll back approved releases. Only `published`
content is written to the policy file and affects runtime decisions. Release
hashes, review comments, actors, and transitions are stored in SQLite.

## Notes

The policy format is JSON-compatible and validated by `inspect_policy`.
Use the profile editor for experimentation, then point replay and runtime
commands at the chosen policy path with `--policy`.
Each save in the Console can record a version note and create an audited
SQLite-backed policy version entry for later rollback.
