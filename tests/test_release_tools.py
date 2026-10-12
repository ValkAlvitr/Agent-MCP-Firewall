import tempfile
import unittest
from unittest.mock import patch

from scripts import check_release_consistency
from scripts.health_supervisor import healthy


class ReleaseToolTests(unittest.TestCase):
    def test_release_consistency_reports_current_mismatches_without_throwing(self):
        result = check_release_consistency.check()
        self.assertIn("schema_version", result)
        self.assertIn("findings", result)

    def test_health_supervisor_rejects_unreachable_endpoint(self):
        self.assertFalse(healthy("http://127.0.0.1:1/health", 0.1))
