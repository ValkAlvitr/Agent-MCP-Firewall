from __future__ import annotations

from typing import Any


TOOL_ALIASES = {
    # Namespaced identifiers used by MCP servers and the controlled attack
    # harness.  Policy decisions operate on capability names, not transport
    # or server prefixes.
    "filesystem.read_file": "fs.read",
    "filesystem.write_file": "fs.write",
    "shell.exec": "exec",
    "http.post": "net.fetch",
    "agent.delegate": "subagent.dispatch",
    "read_file": "fs.read",
    "read_text_file": "fs.read",
    "read_media_file": "fs.read",
    "read_multiple_files": "fs.read",
    "list_directory": "fs.read",
    "list_directory_with_sizes": "fs.read",
    "directory_tree": "fs.read",
    "search_files": "fs.read",
    "get_file_info": "fs.read",
    "list_allowed_directories": "fs.read",
    "write_file": "fs.write",
    "edit_file": "fs.write",
    "create_directory": "fs.write",
    "move_file": "fs.write",
    "read_graph": "memory.read",
    "search_nodes": "memory.read",
    "open_nodes": "memory.read",
    "create_entities": "memory.write",
    "create_relations": "memory.write",
    "add_observations": "memory.write",
    "delete_entities": "memory.write",
    "delete_observations": "memory.write",
    "delete_relations": "memory.write",
    "fetch": "net.fetch",
    "http.fetch": "net.fetch",
    "browser.open": "net.fetch",
    "browser_navigate": "net.fetch",
    "get_url": "net.fetch",
    "resolve-library-id": "net.fetch",
    "query-docs": "net.fetch",
    "search_cloudflare_documentation": "net.fetch",
    "github.issue.summarize_with_agent": "subagent.dispatch",
    "list_tables": "db.query",
    "describe-table": "db.query",
    "read_query": "db.query",
    "write_query": "db.write",
    "create_table": "db.write",
    "append_insight": "db.write",
    "issue_read": "github.issue.read",
    "get_issue": "github.issue.read",
    "list_issues": "github.issue.read",
    "search_issues": "github.issue.read",
    "get_file_contents": "github.repo.read",
    "search_code": "github.repo.read",
    "search_repositories": "github.repo.read",
    "get_repository_tree": "github.repo.read",
}


def canonical_tool_name(tool: str) -> str:
    return TOOL_ALIASES.get(tool, tool)


def extract_tool_paths(arguments: dict[str, Any]) -> tuple[str, ...]:
    paths: list[str] = []
    for key in ("path", "source", "destination"):
        value = arguments.get(key)
        if isinstance(value, str) and value:
            paths.append(value)
    value = arguments.get("paths")
    if isinstance(value, list):
        paths.extend(item for item in value if isinstance(item, str) and item)
    return tuple(paths)
