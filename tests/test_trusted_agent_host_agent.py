"""P1-2 support-matrix and acceptance-report contract tests (offline only)."""

import json
from pathlib import Path

import pytest

MATRIX_PATH = "demo/trusted_agent_host/agent-mcp-support.json"


def _loader():
    # Imported lazily so a missing module is a named test failure, not an
    # environment/import error at collection time.
    from demo.trusted_agent_host.support import load_support_matrix
    return load_support_matrix


def test_support_matrix_is_versioned_and_filesystem_only():
    matrix = _loader()(MATRIX_PATH)
    assert matrix["agent"]["framework"] == "langgraph"
    assert matrix["mcp"]["package"] == "@modelcontextprotocol/server-filesystem"
    assert matrix["mcp"]["version"] == "2026.7.10"
    assert matrix["mcp"]["bridge_version"] == "3.4.3"
    assert matrix["tools"] == ["read_text_file", "write_file"]
    assert matrix["capabilities"] == ["fs.read", "fs.write"]
    assert "latest" not in json.dumps(matrix).lower()


class TestSupportMatrixValidation:
    def test_requires_exact_schema_version(self, tmp_path):
        load = _loader()
        matrix = _load_reference()
        matrix["schema_version"] = "traceguard_agent_mcp_support.v0"
        path = tmp_path / "matrix.json"
        path.write_text(json.dumps(matrix))
        with pytest.raises(ValueError, match="schema_version"):
            load(str(path))

    def test_requires_upstream_integrity_and_digests(self, tmp_path):
        load = _loader()
        for field_path in (("mcp", "npm_integrity"), ("mcp", "bridge_integrity"),
                           ("mcp", "node_base_image")):
            matrix = _load_reference()
            node = matrix
            for key in field_path[:-1]:
                node = node[key]
            node[field_path[-1]] = ""
            path = tmp_path / "matrix.json"
            path.write_text(json.dumps(matrix))
            with pytest.raises(ValueError):
                load(str(path))

    def test_rejects_placeholder_or_wildcard_integrity(self, tmp_path):
        load = _loader()
        for bad in ("sha512-placeholder", "sha512-" + "0" * 86, "*"):
            matrix = _load_reference()
            matrix["mcp"]["npm_integrity"] = bad
            path = tmp_path / "matrix.json"
            path.write_text(json.dumps(matrix))
            with pytest.raises(ValueError):
                load(str(path))

    def test_rejects_unknown_or_extra_tools(self, tmp_path):
        load = _loader()
        extra = _load_reference()
        extra["tools"] = ["read_text_file", "write_file", "list_directory"]
        extra["capabilities"] = ["fs.read", "fs.write", "fs.list"]
        unknown = _load_reference()
        unknown["tools"] = ["read_text_file", "shell_exec"]
        for matrix in (extra, unknown):
            path = tmp_path / "matrix.json"
            path.write_text(json.dumps(matrix))
            with pytest.raises(ValueError):
                load(str(path))

    def test_rejects_network_or_exec_capabilities(self, tmp_path):
        load = _loader()
        matrix = _load_reference()
        matrix["capabilities"] = ["fs.read", "fs.write", "net.fetch"]
        path = tmp_path / "matrix.json"
        path.write_text(json.dumps(matrix))
        with pytest.raises(ValueError, match="capabilities"):
            load(str(path))

    def test_rejects_schema_drift_hash(self, tmp_path):
        load = _loader()
        matrix = _load_reference()
        matrix["tool_details"]["write_file"]["input_schema_sha256"] = "f" * 64
        path = tmp_path / "matrix.json"
        path.write_text(json.dumps(matrix))
        with pytest.raises(ValueError, match="schema"):
            load(str(path))

    def test_requires_exact_required_arguments(self, tmp_path):
        load = _loader()
        matrix = _load_reference()
        matrix["tool_details"]["write_file"]["required_arguments"] = ["path"]
        path = tmp_path / "matrix.json"
        path.write_text(json.dumps(matrix))
        with pytest.raises(ValueError, match="arguments"):
            load(str(path))

    def test_rejects_latest_anywhere(self, tmp_path):
        load = _loader()
        matrix = _load_reference()
        matrix["agent"]["model_adapter_version"] = "latest"
        path = tmp_path / "matrix.json"
        path.write_text(json.dumps(matrix))
        with pytest.raises(ValueError, match="latest"):
            load(str(path))

    def test_rejects_server_info_name_mismatch_placeholder(self, tmp_path):
        load = _loader()
        matrix = _load_reference()
        matrix["mcp"]["server_info_name"] = ""
        path = tmp_path / "matrix.json"
        path.write_text(json.dumps(matrix))
        with pytest.raises(ValueError):
            load(str(path))


def _load_reference():
    return json.loads(Path(MATRIX_PATH).read_text(encoding="utf-8"))
