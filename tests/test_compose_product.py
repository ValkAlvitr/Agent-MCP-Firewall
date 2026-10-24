import re
import unittest
from pathlib import Path
import yaml


class ComposeProductTests(unittest.TestCase):
    def test_production_compose_has_private_services_and_secret_boundary(self):
        compose = Path("docker-compose.yml").read_text(encoding="utf-8")
        for service in ("reverse-proxy:", "traceguard-migrate:", "traceguard-gateway-1:", "traceguard-gateway-2:", "traceguard-gateway-3:", "traceguard-control-plane:", "traceguard-worker:", "postgres:", "qdrant:"):
            self.assertIn(service, compose)
        self.assertIn("internal: true", compose)
        self.assertIn("postgres_password", compose)
        self.assertIn("read_only: true", compose)
        self.assertNotIn("POSTGRES_PASSWORD: traceguard", compose)

    def test_product_compose_defaults_exclude_demo_automation_and_inline_secrets(self):
        compose = yaml.safe_load(Path("docker-compose.yml").read_text(encoding="utf-8"))
        services = compose["services"]
        self.assertEqual(services["qdrant"]["profiles"], ["qdrant"])
        for name, service in services.items():
            command = " ".join(str(value) for value in service.get("command", []))
            lowered = f"{name} {command}".casefold()
            self.assertNotRegex(lowered, r"attack.stream|auto.cve|run_all_cve|model_attack")
            self.assertNotIn("api_key:", command.casefold())
        self.assertRegex(services["postgres"]["environment"]["POSTGRES_PASSWORD_FILE"], r"^/run/secrets/")
        self.assertRegex(services["audit-postgres"]["environment"]["POSTGRES_PASSWORD_FILE"], r"^/run/secrets/")
        for name in ("traceguard-gateway-1", "traceguard-gateway-2", "traceguard-gateway-3", "traceguard-control-plane", "traceguard-worker"):
            self.assertTrue(services[name]["read_only"])
        self.assertTrue(compose["networks"]["private"]["internal"])

    def test_product_services_use_one_explicit_release_image_tag(self):
        compose = yaml.safe_load(Path("docker-compose.yml").read_text(encoding="utf-8"))
        expected = "traceguard:${TRACEGUARD_IMAGE_TAG:?TRACEGUARD_IMAGE_TAG must be set to a release tag}"
        for name in (
            "traceguard-migrate", "traceguard-gateway-1", "traceguard-gateway-2",
            "traceguard-gateway-3", "traceguard-control-plane", "traceguard-worker",
        ):
            self.assertEqual(compose["services"][name]["image"], expected)

    def test_readme_links_to_product_deployment_and_release_gate(self):
        readme = Path("README.md").read_text(encoding="utf-8")
        self.assertIn("deploy/product-deployment-zh.md", readme)
        self.assertIn("bash scripts/product_ci.sh", readme)

    def test_deployment_runbook_makes_file_secrets_readable_to_runtime_uid(self):
        runbook = Path("deploy/product-deployment-zh.md").read_text(encoding="utf-8")
        self.assertIn("sudo chown 10001:10001", runbook)
        self.assertIn("sudo chmod 0600", runbook)

    def test_deployment_runbook_recreates_proxy_after_upgrade_and_rollback(self):
        runbook = Path("deploy/product-deployment-zh.md").read_text(encoding="utf-8")
        self.assertGreaterEqual(runbook.count("up -d --no-build --force-recreate reverse-proxy"), 2)

    def test_postgres_reserves_connection_budget_for_scaled_workers(self):
        compose = Path("docker-compose.yml").read_text(encoding="utf-8")
        postgres = re.search(
            r"^  postgres:\n(.*?)(?=^  [a-z][a-z0-9-]*:\n|\Z)",
            compose,
            re.MULTILINE | re.DOTALL,
        ).group(1)
        self.assertIn('command: ["postgres", "-c", "max_connections=160"]', postgres)

    def test_application_services_wait_for_successful_migration(self):
        compose = Path("docker-compose.yml").read_text(encoding="utf-8")
        def service_block(name):
            match = re.search(
                rf"^  {re.escape(name)}:\n(.*?)(?=^  [a-z][a-z0-9-]*:\n|\Z)",
                compose,
                re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(match)
            return match.group(1)

        migration = service_block("traceguard-migrate")
        self.assertIn('command: ["postgres-migrate"]', migration)
        for service in ("traceguard-gateway-1:", "traceguard-gateway-2:", "traceguard-gateway-3:", "traceguard-control-plane:", "traceguard-worker:"):
            block = service_block(service[:-1])
            self.assertIn("traceguard-migrate:\n        condition: service_completed_successfully", block)

    def test_worker_waits_for_audit_database_before_connecting(self):
        compose = Path("docker-compose.yml").read_text(encoding="utf-8")
        worker = re.search(
            r"^  traceguard-worker:\n(.*?)(?=^  [a-z][a-z0-9-]*:\n|\Z)",
            compose, re.MULTILINE | re.DOTALL,
        ).group(1)
        self.assertIn("audit-postgres:\n        condition: service_healthy", worker)

    def test_control_plane_accepts_explicit_bootstrap_credentials(self):
        compose = Path("docker-compose.yml").read_text(encoding="utf-8")
        control_plane = re.search(
            r"^  traceguard-control-plane:\n(.*?)(?=^  [a-z][a-z0-9-]*:\n|\Z)",
            compose,
            re.MULTILINE | re.DOTALL,
        ).group(1)
        self.assertIn(
            "TRACEGUARD_AUTH_BOOTSTRAP_USERNAME: ${TRACEGUARD_AUTH_BOOTSTRAP_USERNAME:?TRACEGUARD_AUTH_BOOTSTRAP_USERNAME must be set}",
            control_plane,
        )
        self.assertIn(
            "TRACEGUARD_AUTH_BOOTSTRAP_PASSWORD: ${TRACEGUARD_AUTH_BOOTSTRAP_PASSWORD:?TRACEGUARD_AUTH_BOOTSTRAP_PASSWORD must be set}",
            control_plane,
        )

    def test_gateway_credentials_and_single_worker_are_required(self):
        compose = Path("docker-compose.yml").read_text(encoding="utf-8")
        self.assertEqual(compose.count('"--workers", "1"'), 3)
        self.assertEqual(compose.count("TRACEGUARD_GATEWAY_CREDENTIALS_FILE: /run/secrets/gateway_credentials"), 3)
        self.assertEqual(compose.count("secrets: [postgres_password, gateway_credentials]"), 3)

    def test_policy_volume_is_initialized_before_policy_consumers_start(self):
        compose = Path("docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("traceguard-policy-init:", compose)
        initializer = re.search(
            r"^  traceguard-policy-init:\n(.*?)(?=^  [a-z][a-z0-9-]*:\n|\Z)",
            compose,
            re.MULTILINE | re.DOTALL,
        ).group(1)
        self.assertIn('user: "0:0"', initializer)
        self.assertIn("traceguard_policy:/var/lib/traceguard/policies", initializer)
        self.assertIn("./policies/default.yaml:/source/default.yaml:ro", initializer)
        self.assertIn("cp /source/default.yaml /var/lib/traceguard/policies/published.yaml", initializer)
        for service in ("traceguard-gateway-1", "traceguard-gateway-2", "traceguard-gateway-3", "traceguard-control-plane"):
            block = re.search(
                rf"^  {service}:\n(.*?)(?=^  [a-z][a-z0-9-]*:\n|\Z)",
                compose,
                re.MULTILINE | re.DOTALL,
            ).group(1)
            self.assertIn("traceguard-policy-init:\n        condition: service_completed_successfully", block)

    def test_image_and_proxy_configuration_exist(self):
        dockerfile = Path("Dockerfile").read_text(encoding="utf-8")
        proxy = Path("deploy/nginx/traceguard.conf").read_text(encoding="utf-8")
        self.assertIn("useradd", dockerfile)
        self.assertIn("USER 10001:10001", dockerfile)
        self.assertIn("client_max_body_size", proxy)
        self.assertIn("traceguard-control-plane:8765", proxy)
        self.assertIn("listen 8443 ssl", proxy)
        self.assertIn("ssl_certificate_key", proxy)

    def test_image_definition_is_locked_and_has_provenance_labels(self):
        dockerfile = Path("Dockerfile").read_text(encoding="utf-8")
        dockerignore = Path(".dockerignore").read_text(encoding="utf-8")

        self.assertIn(
            "FROM python:3.11-slim@sha256:db3ff2e1800a8581e2c48a27c3995339d47bdf046da21c7627accd3d51053a93",
            dockerfile,
        )
        self.assertRegex(dockerfile, r"(?m)^COPY .*\buv\.lock\b")
        self.assertIn("!uv.lock", dockerignore)
        self.assertIn("uv sync --frozen --no-dev", dockerfile)
        self.assertIn('LABEL org.opencontainers.image.revision="${TRACEGUARD_SOURCE_REVISION}"', dockerfile)
        self.assertIn("com.traceguard.source-tree", dockerfile)
        self.assertIn("org.opencontainers.image.policy-sha256", dockerfile)
        self.assertIn("USER 10001:10001", dockerfile)

    def test_mcp_proxy_uses_sticky_routing_without_unsafe_failover(self):
        proxy = Path("deploy/nginx/traceguard.conf").read_text(encoding="utf-8")

        self.assertIn("upstream traceguard_gateways", proxy)
        self.assertIn("hash $http_authorization consistent;", proxy)
        self.assertIn("proxy_next_upstream off;", proxy)
        for gateway in ("traceguard-gateway-1", "traceguard-gateway-2", "traceguard-gateway-3"):
            self.assertIn(f"server {gateway}:8080;", proxy)
        self.assertIn("proxy_pass http://traceguard_gateways/mcp;", proxy)
        self.assertIn("proxy_set_header Host $host;", proxy)
        self.assertIn("proxy_set_header X-Forwarded-Proto $scheme;", proxy)
        self.assertIn("proxy_set_header X-Real-IP $remote_addr;", proxy)
        # Client idle limits do not enable upstream connection reuse.
        self.assertNotRegex(proxy, r"\bkeepalive\s+\d+\s*;")
        self.assertNotIn("proxy_http_version 1.1", proxy)

    def test_private_backend_proxy_scales_real_host_mcp_replicas(self):
        proxy = Path("deploy/nginx/mcp-backend.conf").read_text(encoding="utf-8")

        for backend in ("8089", "8090", "8091"):
            self.assertIn(f"server host.docker.internal:{backend};", proxy)
        self.assertIn("location = /mcp", proxy)
        self.assertIn("proxy_pass http://test_mcp_backends/mcp;", proxy)
        health = re.search(r"location = /health \{(.*?)\n    \}", proxy, re.DOTALL).group(1)
        self.assertIn("return 200 '{\"ok\":true}';", health)

    def test_private_backend_proxy_is_unpublished_and_required_by_gateways(self):
        compose = Path("docker-compose.yml").read_text(encoding="utf-8")
        block = re.search(
            r"^  mcp-backend-proxy:\n(.*?)(?=^  [a-z][a-z0-9-]*:\n|\Z)",
            compose,
            re.MULTILINE | re.DOTALL,
        ).group(1)
        self.assertIn("nginx:1.27-alpine", block)
        self.assertIn("networks: [edge, private]", block)
        self.assertIn("host.docker.internal:host-gateway", block)
        self.assertNotIn("ports:", block)
        for gateway in ("traceguard-gateway-1", "traceguard-gateway-2", "traceguard-gateway-3"):
            gateway_block = re.search(
                rf"^  {gateway}:\n(.*?)(?=^  [a-z][a-z0-9-]*:\n|\Z)",
                compose,
                re.MULTILINE | re.DOTALL,
            ).group(1)
            self.assertIn("mcp-backend-proxy:\n        condition: service_healthy", gateway_block)

    def test_test_backend_replica_script_uses_unprivileged_owner_and_fixed_ports(self):
        script = Path("deploy/start-test-mcp-backend-replicas.sh").read_text(encoding="utf-8")
        self.assertIn("sudo -iu mcp-fs-user", script)
        self.assertIn("mcp-server-filesystem", script)
        self.assertIn("mcp-server-filesystem -- --host", script)
        self.assertIn("for port in 8090 8091", script)
        self.assertIn("--port ${port}", script)
        self.assertIn("--allowed-directories /srv/mcp-allowed-files", script)

    def test_only_reverse_proxy_publishes_host_ports(self):
        compose = Path("docker-compose.yml").read_text(encoding="utf-8")
        self.assertEqual(compose.count("      - \"${TRACEGUARD_HTTP_PORT:-8443}:8443\""), 1)
        for internal in ("traceguard-gateway-1:", "traceguard-gateway-2:", "traceguard-gateway-3:", "traceguard-control-plane:", "traceguard-worker:", "postgres:", "qdrant:"):
            block = compose.split(internal + "\n", 1)[1]
            block = block.split("\n  ", 1)[0]
            self.assertNotIn("    ports:", block)

    def test_worker_metrics_listener_is_private_and_unpublished(self):
        compose = Path("docker-compose.yml").read_text(encoding="utf-8")
        worker = re.search(
            r"^  traceguard-worker:\n(.*?)(?=^  [a-z][a-z0-9-]*:\n|\Z)",
            compose,
            re.MULTILINE | re.DOTALL,
        ).group(1)
        self.assertIn('TRACEGUARD_WORKER_METRICS_HOST: ""', worker)
        self.assertIn("TRACEGUARD_WORKER_METRICS_PORT: 0", worker)
        self.assertIn("networks: [private]", worker)
        self.assertNotIn("ports:", worker)
