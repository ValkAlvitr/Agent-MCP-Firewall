"""Gateway credential snapshot and matching contracts."""

import hashlib
import json
import stat

import pytest

from traceguard.gateway_auth import GatewayCredentials


def _write_clients(path, rows, mode=0o600):
    path.write_text(json.dumps({"clients": rows}))
    path.chmod(mode)


def _row(tmp_path, client_id="fixture", token=None, workspace=None, user_request="Read README.md."):
    token = token or (client_id + "-token-" + "x" * 32)
    return {"client_id": client_id, "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
            "user_request": user_request, "workspace_root": workspace or str(tmp_path)}


def _token(client_id="fixture"):
    return client_id + "-token-" + "x" * 32


def test_snapshot_match_does_not_reload_changed_file(tmp_path):
    token = "snapshot-unit-test-" + "x" * 32
    row = {"client_id": "fixture", "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
           "user_request": "Read README.md.", "workspace_root": str(tmp_path)}
    path = tmp_path / "clients.json"
    path.write_text(json.dumps({"clients": [row]}))
    path.chmod(0o600)
    credentials = GatewayCredentials(path)
    snapshot = credentials.snapshot()
    path.write_text("{")
    assert credentials.match("Bearer " + token, snapshot) == snapshot[0]


def test_snapshot_reflects_current_file(tmp_path):
    path = tmp_path / "clients.json"
    _write_clients(path, [_row(tmp_path, client_id="alice"), _row(tmp_path, client_id="bob")])
    credentials = GatewayCredentials(path)
    assert len(credentials.snapshot()) == 2
    _write_clients(path, [_row(tmp_path, client_id="alice")])
    assert [p.client_id for p in credentials.snapshot()] == ["alice"]


@pytest.mark.parametrize("mutation", [
    pytest.param(lambda path, tmp_path: path.unlink(), id="missing-file"),
    pytest.param(lambda path, tmp_path: path.write_text("{"), id="corrupt-json"),
    pytest.param(lambda path, tmp_path: _write_clients(path, []), id="empty-clients"),
    pytest.param(lambda path, tmp_path: _write_clients(
        path, [_row(tmp_path, client_id="alice"), _row(tmp_path, client_id="alice", token=_token("bob"))]),
        id="duplicate-client-id"),
    pytest.param(lambda path, tmp_path: _write_clients(
        path, [_row(tmp_path, client_id="alice"), _row(tmp_path, client_id="bob", token=_token("alice"))]),
        id="duplicate-token-hash"),
    pytest.param(lambda path, tmp_path: _write_clients(
        path, [_row(tmp_path, workspace="relative/path")]), id="relative-workspace"),
    pytest.param(lambda path, tmp_path: _write_clients(
        path, [_row(tmp_path, workspace=str(tmp_path / "missing"))]), id="missing-workspace"),
    pytest.param(lambda path, tmp_path: _write_clients(path, [_row(tmp_path)], mode=0o660), id="group-writable-file"),
    pytest.param(lambda path, tmp_path: _write_clients(path, [_row(tmp_path)], mode=0o602), id="world-writable-file"),
])
def test_broken_configuration_grants_no_identity(tmp_path, mutation):
    path = tmp_path / "clients.json"
    _write_clients(path, [_row(tmp_path)])
    credentials = GatewayCredentials(path)
    mutation(path, tmp_path)
    # Missing files surface as FileNotFoundError (an OSError); every other
    # configuration fault is a ValueError. Both mean: no identity is granted.
    with pytest.raises((ValueError, OSError)):
        credentials.authenticate("Bearer " + _token())


@pytest.mark.parametrize("authorization", [
    "",
    "bearer",
    "Basic dXNlcjpwYXNz",
    "bearer " + "x" * 31,
    "bearer " + "x" * 4097,
    "bearer abc\tx" + "y" * 30,
    "bearer " + "z" * 32 + " trailing",
])
def test_malformed_bearer_matches_no_principal(tmp_path, authorization):
    path = tmp_path / "clients.json"
    _write_clients(path, [_row(tmp_path)])
    credentials = GatewayCredentials(path)
    assert credentials.match(authorization, credentials.snapshot()) is None
    assert credentials.authenticate(authorization) is None


def test_foreign_token_matches_no_principal(tmp_path):
    path = tmp_path / "clients.json"
    _write_clients(path, [_row(tmp_path, client_id="alice")])
    credentials = GatewayCredentials(path)
    assert credentials.match("Bearer " + _token("mallory"), credentials.snapshot()) is None


def test_authenticate_reloads_file_each_call(tmp_path):
    path = tmp_path / "clients.json"
    _write_clients(path, [_row(tmp_path, client_id="alice")])
    credentials = GatewayCredentials(path)
    assert credentials.authenticate("Bearer " + _token("alice")).client_id == "alice"
    _write_clients(path, [_row(tmp_path, client_id="bob")])
    assert credentials.authenticate("Bearer " + _token("alice")) is None
    assert credentials.authenticate("Bearer " + _token("bob")).client_id == "bob"
