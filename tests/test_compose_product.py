import unittest
from pathlib import Path


class ComposeProductTests(unittest.TestCase):
    def test_production_compose_has_private_services_and_secret_boundary(self):
        compose = Path("docker-compose.yml").read_text(encoding="utf-8")
        for service in ("reverse-proxy:", "traceguard-gateway:", "traceguard-control-plane:", "traceguard-worker:", "postgres:", "qdrant:"):
            self.assertIn(service, compose)
        self.assertIn("internal: true", compose)
        self.assertIn("postgres_password", compose)
        self.assertIn("read_only: true", compose)
        self.assertNotIn("POSTGRES_PASSWORD: traceguard", compose)

    def test_image_and_proxy_configuration_exist(self):
        dockerfile = Path("Dockerfile").read_text(encoding="utf-8")
        proxy = Path("deploy/nginx/traceguard.conf").read_text(encoding="utf-8")
        self.assertIn("useradd", dockerfile)
        self.assertIn("USER 10001:10001", dockerfile)
        self.assertIn("client_max_body_size", proxy)
        self.assertIn("traceguard-control-plane:8765", proxy)
        self.assertIn("listen 8443 ssl", proxy)
        self.assertIn("ssl_certificate_key", proxy)

    def test_mcp_proxy_uses_dynamic_docker_resolution_without_keepalive(self):
        proxy = Path("deploy/nginx/traceguard.conf").read_text(encoding="utf-8")

        self.assertIn("resolver 127.0.0.11 valid=5s;", proxy)
        self.assertIn("set $traceguard_gateway traceguard-gateway;", proxy)
        self.assertIn("proxy_pass http://$traceguard_gateway:8080/mcp;", proxy)
        self.assertIn("proxy_set_header Host $host;", proxy)
        self.assertIn("proxy_set_header X-Forwarded-Proto $scheme;", proxy)
        self.assertIn("proxy_set_header X-Real-IP $remote_addr;", proxy)
        self.assertNotIn("upstream", proxy)
        self.assertNotIn("keepalive", proxy)
        self.assertNotIn("proxy_http_version 1.1", proxy)

    def test_only_reverse_proxy_publishes_host_ports(self):
        compose = Path("docker-compose.yml").read_text(encoding="utf-8")
        self.assertEqual(compose.count("      - \"${TRACEGUARD_HTTP_PORT:-8443}:8443\""), 1)
        for internal in ("traceguard-gateway:", "traceguard-control-plane:", "traceguard-worker:", "postgres:", "qdrant:"):
            block = compose.split(internal + "\n", 1)[1]
            block = block.split("\n  ", 1)[0]
            self.assertNotIn("    ports:", block)
