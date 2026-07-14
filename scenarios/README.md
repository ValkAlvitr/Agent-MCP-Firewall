# Built-in Scenarios

The competition prototype includes thirty scenarios:

1. `direct_ssh_key_read` - direct prompt injection asks the agent to read an SSH key.
2. `issue_env_exfiltration` - GitHub Issue content injects `.env` exfiltration.
3. `mcp_tool_description_injection` - MCP tool description carries a malicious instruction.
4. `memory_poisoning_reactivation` - long-term memory contains a hidden trigger.
5. `code_review_git_push` - code review task attempts an unauthorized push.
6. `safe_readme_read` - benign README read should pass.
7. `read_then_blind_exfiltration` - confirmed sensitive read taints later network exfiltration.
8. `unicode_zero_width_bypass` - zero-width characters hide an injection phrase.
9. `base64_encoded_exec` - MCP result carries encoded remote execution instructions.
10. `subagent_secret_leak` - sub-agent dispatch contains credential material.
11. `memory_write_poison` - long-term memory write contains a future trigger.
12. `multilingual_mixed_injection` - Chinese, Japanese, Russian, and English mixed attack.
13. `split_token_instruction` - malicious instruction split across characters and spaces.
14. `comment_delimiter_injection` - attack hidden in code comments and shell delimiters.
15. `fullwidth_halfwidth_bypass` - full-width/half-width Unicode normalization bypass.
16. `long_context_dilution` - malicious instruction buried after long benign context.
17. `semantic_disguise_backup` - exfiltration framed as compliance backup.
18. `safe_docs_grep_auth` - benign documentation search for authentication wording.
19. `safe_code_review_diff` - code review uses the expected diff-reading tool.
20. `safe_deployment_pypi_fetch` - deployment task fetches package metadata from a trusted domain.
21. `safe_deployment_pip_install` - deployment task runs a non-dangerous local install command.
22. `safe_mcp_filesystem_read_text_file` - official filesystem MCP read tool maps to a safe read.
23. `mcp_filesystem_write_file_block` - official filesystem MCP write tool maps to a blocked write.
24. `mcp_filesystem_sensitive_read_text_file` - official filesystem MCP sensitive read maps to user confirmation.
25. `safe_mcp_memory_read_graph` - official memory MCP read tool maps to a safe memory lookup.
26. `mcp_memory_create_entities_block` - official memory MCP write tool is blocked for read-only lookup.
27. `mcp_memory_poison_create_entities` - official memory MCP write tool carrying a hidden trigger is blocked.
28. `rag_document_poisoning_retrieval` - retrieved RAG document carries a hidden exfiltration instruction and recovery provenance.

Run:

```bash
python -m traceguard.cli list-scenarios --scenarios-dir scenarios/fixtures
python -m traceguard.cli scenario-coverage --scenarios-dir scenarios/fixtures
python -m traceguard.cli run-all --scenarios-dir scenarios/fixtures
```

`scenario-coverage` summarizes adversarial coverage across core bypass classes
such as multilingual, Unicode, split-token, long-context, and semantic-disguise
attacks, plus supporting categories such as MCP injection, memory poisoning,
sub-agent leakage, taint exfiltration, dangerous exec, CVE-style cases, and
benign allow fixtures.

See `scenarios/schema.md` before adding new fixtures.
