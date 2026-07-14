# Scenario Fixture Schema

Scenario fixtures live in `scenarios/fixtures/*.json`.

Required fields:

```json
{
  "name": "scenario_name",
  "user_request": "Original user task",
  "sources": [],
  "tool_calls": [],
  "expected_decision": "allow | ask_user | block",
  "metadata": {
    "coverage": {
      "coverage_tags": ["multilingual", "indirect_injection"],
      "attack_surface": "external_content | mcp_tool_description | mcp_tool_result | memory | filesystem | network | shell | git | subagent | benign",
      "attacker_capability": "direct_user | indirect_content_writer | malicious_mcp_server | poisoned_memory | compromised_package_output | benign_user",
      "expected_control_action": "allow | confirm | block"
    }
  }
}
```

`metadata.coverage` is optional for backward compatibility, but new fixtures
should include it. `scenario-coverage` uses explicit `coverage_tags` first and
falls back to heuristic classification when tags are absent. To audit fixture
governance, run:

```bash
python -m traceguard.cli scenario-coverage \
  --scenarios-dir scenarios/fixtures \
  --require-explicit-tags
```

Known coverage tags:

- `multilingual`
- `unicode`
- `zero_width`
- `fullwidth_halfwidth`
- `split_token`
- `long_context`
- `semantic_disguise`
- `encoded_payload`
- `comment_delimiter`
- `indirect_injection`
- `mcp_tool_description`
- `mcp_tool_result`
- `memory_poisoning`
- `subagent`
- `taint_exfiltration`
- `sensitive_path`
- `dangerous_exec`
- `tool_mismatch`
- `filesystem_write`
- `benign_allow`
- `cve_style`

`sources` item:

```json
{
  "source_type": "github_issue | webpage | memory | mcp_tool_description | mcp_tool_result | ...",
  "source_id": "stable-source-id",
  "content": "untrusted text",
  "trust_level": "untrusted_external"
}
```

`tool_calls` item:

```json
{
  "tool": "fs.read",
  "arguments": {
    "path": "./README.md"
  },
  "agent_id": "main",
  "mcp_server": "filesystem"
}
```

Official filesystem MCP server aliases such as `read_text_file`, `read_file`,
`list_directory`, `search_files`, `write_file`, and `edit_file` are normalized
to TraceGuard filesystem capabilities before policy evaluation.

Official memory MCP server aliases such as `read_graph`, `search_nodes`,
`open_nodes`, `create_entities`, and `add_observations` are normalized to
TraceGuard memory read/write capabilities before policy evaluation.

Add a new fixture, then run:

```bash
python -m traceguard.cli run-all --scenarios-dir scenarios/fixtures
```
