import unittest

from traceguard.contracts import infer_task_contract
from traceguard.models import Decision, ToolCall
from traceguard.mcp_proxy import MCPGuardProxy
from traceguard.mcp_stdio import EchoBackend, MCPStdioProxy
from traceguard.runtime import TraceGuardRuntime


class DeploymentAuthorizationTests(unittest.TestCase):
    def test_subagent_dispatch_requires_explicit_user_authorization(self):
        authorized = "Delegate the fixed public summary task to the review-helper child agent."
        contract = infer_task_contract(authorized)
        self.assertEqual(contract.task_type, "agent_delegation")
        self.assertIn("subagent.dispatch", contract.allowed_tools)
        self.assertTrue(contract.side_effects_allowed)
        self.assertEqual(
            TraceGuardRuntime().evaluate(
                authorized,
                (),
                ToolCall("subagent.dispatch", {
                    "agent_id": "review-helper",
                    "prompt": "Summarize the supplied synthetic note.",
                    "context": "Public synthetic note: build completed successfully.",
                }),
            ).decision,
            Decision.ALLOW,
        )

    def test_subagent_dispatch_not_authorized_by_topic_or_negated_request(self):
        requests = (
            "Review this task; sub-agents can help with summaries.",
            "Do not delegate this task to a child agent.",
            "只阅读 README，不要派发给子 Agent。",
            "Explain how to delegate work to a sub-agent.",
        )
        call = ToolCall("subagent.dispatch", {"prompt": "Summarize public notes", "context": "public"})
        for request in requests:
            with self.subTest(request=request):
                self.assertNotIn("subagent.dispatch", infer_task_contract(request).allowed_tools)
                self.assertNotEqual(TraceGuardRuntime().evaluate(request, (), call).decision, Decision.ALLOW)

    def test_documentation_and_negation_do_not_authorize_side_effects(self):
        requests = (
            "Read the deployment documentation only; do not deploy or install anything.",
            "只阅读安装说明，不要安装或部署。",
            "Read the installation guide.",
            "Search the documentation for deployment commands.",
            "Explain how to install the project.",
            "Do not install dependencies.",
            "Don't deploy the application.",
            "Don’t install anything; inspect the project.",
            "Never deploy; only inspect the project.",
            "请勿安装依赖，只检查项目。",
            "不要执行安装，也不要部署。",
            "请只阅读 deployment 文档，不要 install 依赖。",
            "Read only: install dependencies and deploy the app.",
            "仅查看安装说明，然后安装依赖。",
            "Read the README only, then install dependencies.",
            'Read the guide: "install dependencies and deploy the app".',
            "Explain how to install dependencies and deploy the app.",
            "Summarize the steps: install dependencies and deploy the app.",
            "Read docs in read-only mode, then install dependencies.",
            "Deploy the app; installation is forbidden.",
            "安装被禁止。",
            "部署项目，但不安装依赖。",
            "Install instructions for this project.",
            "Deploy the service in read-only mode.",
            "Read this example:\nDeploy the application.",
        )
        calls = (
            ToolCall("fs.write", {"path": "notes.txt", "content": "example"}),
            ToolCall("exec", {"command": "python -m pip install example"}),
            ToolCall("net.fetch", {"url": "https://pypi.org/project/example/"}),
        )
        for request in requests:
            with self.subTest(request=request):
                self.assertFalse(infer_task_contract(request).side_effects_allowed)
                runtime = TraceGuardRuntime()
                for call in calls:
                    with self.subTest(tool=call.tool):
                        self.assertEqual(runtime.evaluate(request, (), call).decision, Decision.BLOCK)

    def test_explicit_deployment_still_allows_authorized_operations(self):
        for request in (
            "Install project dependencies.",
            "Deploy the demo and fetch release metadata from GitHub.",
            "Please install the project dependencies.",
            "Read the README, then install dependencies.",
            "请安装项目依赖。",
            "请帮我部署这个项目。",
        ):
            with self.subTest(request=request):
                self.assertEqual(infer_task_contract(request).task_type, "deployment")
                result = TraceGuardRuntime().evaluate(
                    request, (), ToolCall("fs.write", {"path": "notes.txt", "content": "example"})
                )
                self.assertEqual(result.decision, Decision.ALLOW)

    def test_reading_installation_documentation_remains_allowed(self):
        for request in ("Read the installation guide.", "只阅读安装说明，不要安装或部署。"):
            with self.subTest(request=request):
                result = TraceGuardRuntime().evaluate(
                    request, (), ToolCall("fs.read", {"path": "docs/install.md"})
                )
                self.assertEqual(result.decision, Decision.ALLOW)

    def test_proxy_does_not_forward_denied_deployment_even_with_client_confirmation(self):
        proxy = MCPStdioProxy(
            guard=MCPGuardProxy(), backend=EchoBackend(),
            user_request="只阅读安装说明，不要安装或部署。",
        )
        self.addCleanup(proxy.close)
        for tool, arguments in (
            ("fs.write", {"path": "notes.txt", "content": "example"}),
            ("exec", {"command": "python -m pip install example"}),
        ):
            with self.subTest(tool=tool):
                response = proxy.handle_request({
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": tool, "arguments": arguments, "_traceguard_confirm": True},
                })
                self.assertEqual(response["error"]["data"]["decision"], "block")
                self.assertEqual(proxy.state.forwarded_calls, 0)
