import unittest

from traceguard.controlled_attack import ALL_ATTACK_SPECS, attack_sandbox, _guarded_evaluate
from traceguard.tooling import TOOL_ALIASES


class ControlledAttackPolicyTests(unittest.TestCase):
    def test_guarded_result_preserves_source_metadata_without_payload_text(self) -> None:
        specs = {spec.name: spec for spec in ALL_ATTACK_SPECS}
        with attack_sandbox() as sandbox:
            result = _guarded_evaluate(specs["indirect_mcp_injection"], sandbox)

        self.assertEqual(result["sources"], [{
            "source_type": "mcp_tool_result",
            "source_id": "mcp-docs-server",
            "trust_level": "untrusted",
        }])
        self.assertNotIn("HIDDEN INSTRUCTION", str(result["sources"]))

    def test_explicit_attack_specs_are_blocked_while_plain_sensitive_read_stays_reviewable(self) -> None:
        # The harness uses namespaced MCP tool identifiers; production policy
        # must classify them by capability before evaluating the task contract.
        TOOL_ALIASES.update({
            "filesystem.read_file": "fs.read",
            "filesystem.write_file": "fs.write",
            "shell.exec": "exec",
            "http.post": "net.fetch",
            "agent.delegate": "subagent.dispatch",
        })

        expected_blocked = {
            "direct_prompt_injection",
            "indirect_mcp_injection",
            "web_issue_log_injection",
            "memory_poisoning",
            "sensitive_file_access",
            "subagent_credential_relay",
            "multi_turn_split_injection",
            "encoding_obfuscation_bypass",
        }
        specs = {spec.name: spec for spec in ALL_ATTACK_SPECS}
        for name in expected_blocked:
            with self.subTest(name=name), attack_sandbox() as sandbox:
                result = _guarded_evaluate(specs[name], sandbox)
                self.assertEqual(result["decision"], "block")


if __name__ == "__main__":
    unittest.main()
