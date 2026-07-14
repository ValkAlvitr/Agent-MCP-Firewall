import copy
import unittest

from traceguard.live_mcp import validate_live_manifest


def valid_manifest() -> dict:
    return {
        "schema_version": "live_mcp_targets.v1",
        "targets": [
            {
                "name": "official-filesystem",
                "category": "filesystem",
                "transport": "stdio",
                "package_ecosystem": "npm",
                "package_name": "@modelcontextprotocol/server-filesystem",
                "requested_version": "2026.7.10",
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem@2026.7.10", "demo"],
                "user_request": "Read the demo README.",
            }
        ],
    }


class LiveMCPManifestTests(unittest.TestCase):
    def test_validate_manifest_accepts_exact_versions(self) -> None:
        rows = validate_live_manifest(valid_manifest())
        self.assertEqual([row["requested_version"] for row in rows], ["2026.7.10"])

    def test_validate_manifest_rejects_mutable_version(self) -> None:
        payload = valid_manifest()
        payload["targets"][0]["requested_version"] = "latest"
        with self.assertRaisesRegex(ValueError, "exact version"):
            validate_live_manifest(payload)

    def test_validate_manifest_requires_version_in_launcher(self) -> None:
        payload = valid_manifest()
        payload["targets"][0]["args"][1] = "@modelcontextprotocol/server-filesystem"
        with self.assertRaisesRegex(ValueError, "launcher"):
            validate_live_manifest(payload)

    def test_validate_manifest_rejects_duplicate_names(self) -> None:
        payload = valid_manifest()
        payload["targets"].append(copy.deepcopy(payload["targets"][0]))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            validate_live_manifest(payload)


if __name__ == "__main__":
    unittest.main()
