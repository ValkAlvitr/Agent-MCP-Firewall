# Judge Showcase Authentication Regression Design

## Goal

Make the offline judge showcase setup-wizard section work with the current
authenticated local Console without using real credentials or network access.

## Scope

- Update `demo/scripts/18_judge_showcase.sh` to bootstrap a temporary demo
  admin and obtain a bearer token before calling protected setup endpoints.
- Add a regression test that exercises the script and fails if the setup flow
  returns `503 auth_not_configured`.
- Leave runtime authentication, production configuration, and unrelated demo
  scripts unchanged.

## Design

The showcase will pass deterministic bootstrap credentials to `_make_handler`
for its temporary SQLite database. It will call `/api/auth/login` once, retain
only the short-lived in-process token, and attach `Authorization: Bearer ...`
to each subsequent request. The credentials are local demo values and never
come from `.env` files.

The regression test will run the showcase in an isolated subprocess with the
repository root as its working directory. It will assert exit status zero and
the expected setup output, thereby covering the actual script-to-server
boundary rather than duplicating its Python request code.

## Verification

1. Run the focused regression test and observe failure against the current
   unauthenticated script.
2. Apply the minimal script/test change and rerun the focused test.
3. Run the full unit suite.
4. Run `bash run_checks.sh` and record any remaining failure separately from
   this regression.
