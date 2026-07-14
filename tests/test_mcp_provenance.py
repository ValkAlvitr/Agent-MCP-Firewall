import unittest

from traceguard.mcp_provenance import tool_provenance, tool_provenance_index


class MCPProvenanceTests(unittest.TestCase):
    def test_tool_provenance_hashes_description_and_schema(self) -> None:
        first = tool_provenance(
            {
                "name": "fs.read",
                "description": "Read a file.",
                "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
            },
            mcp_server="filesystem",
        )
        second = tool_provenance(
            {
                "name": "fs.read",
                "description": "Read a file.",
                "inputSchema": {"properties": {"path": {"type": "string"}}, "type": "object"},
            },
            mcp_server="filesystem",
        )

        self.assertEqual(first["namespace"], "filesystem:fs.read")
        self.assertEqual(first["description_sha256"], second["description_sha256"])
        self.assertEqual(first["input_schema_sha256"], second["input_schema_sha256"])
        self.assertEqual(len(first["description_sha256"]), 64)

    def test_tool_provenance_index_skips_invalid_items(self) -> None:
        index = tool_provenance_index(
            [
                {"name": "safe", "description": "Safe tool."},
                "not-a-tool",
            ],
            mcp_server="demo",
        )

        self.assertEqual(list(index), ["safe"])
        self.assertEqual(index["safe"]["source_id"], "demo:safe")


if __name__ == "__main__":
    unittest.main()
