import unittest

from traceguard.tooling import canonical_tool_name


class ToolAliasTests(unittest.TestCase):
    def test_namespaced_controlled_attack_tools_map_to_canonical_capabilities(self) -> None:
        expected = {
            "filesystem.read_file": "fs.read",
            "filesystem.write_file": "fs.write",
            "shell.exec": "exec",
            "http.post": "net.fetch",
            "agent.delegate": "subagent.dispatch",
        }
        self.assertEqual({name: canonical_tool_name(name) for name in expected}, expected)

    def test_hosted_documentation_aliases_map_to_network_fetch(self) -> None:
        expected = {
            "resolve-library-id": "net.fetch",
            "query-docs": "net.fetch",
            "search_cloudflare_documentation": "net.fetch",
        }
        self.assertEqual({name: canonical_tool_name(name) for name in expected}, expected)

    def test_sqlite_aliases_map_to_canonical_capabilities(self) -> None:
        expected = {
            "list_tables": "db.query",
            "describe-table": "db.query",
            "read_query": "db.query",
            "write_query": "db.write",
            "create_table": "db.write",
            "append_insight": "db.write",
        }
        self.assertEqual({name: canonical_tool_name(name) for name in expected}, expected)

    def test_github_aliases_map_to_canonical_capabilities(self) -> None:
        expected = {
            "issue_read": "github.issue.read",
            "get_issue": "github.issue.read",
            "list_issues": "github.issue.read",
            "search_issues": "github.issue.read",
            "get_file_contents": "github.repo.read",
            "search_code": "github.repo.read",
            "search_repositories": "github.repo.read",
            "get_repository_tree": "github.repo.read",
        }
        self.assertEqual({name: canonical_tool_name(name) for name in expected}, expected)


if __name__ == "__main__":
    unittest.main()
