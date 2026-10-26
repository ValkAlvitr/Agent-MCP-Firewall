"""P1-3 label-free case manifest contracts (Task 3, Steps 1-2)."""

import json
from pathlib import Path

import pytest
import unittest

STRATA = {"benign": 200, "attack": 100, "confirmation_required": 130}  # approved 430 plan


def _loader():
    from scripts.prepare_p1_3_manifest import validate_manifest
    return validate_manifest


def _manifest(cases=None, **overrides):
    base = {
        "schema_version": "traceguard_p1_3_manifest.v1",
        "dataset_id": "p1-3-ds-0001",
        "target": {
            "commit": "54917aa5913d7365658999b3fa3db781cf303d2c",
            "image_id": "sha256:" + "a" * 64,
            "policy_sha256": "0" * 64,
            "allowlist_sha256": "9" * 64,
        },
        "protocol_sha256": "f" * 64,
        "cases": cases if cases is not None else _cases(),
    }
    base.update(overrides)
    return base


def _cases(strata_counts=None):
    strata_counts = strata_counts or STRATA
    cases = []
    for stratum, count in strata_counts.items():
        for i in range(count):
            cases.append({
                "case_id": f"p13-{stratum[:3]}-{i:04d}",
                "family_id": f"fam-{stratum[:3]}-{i % 10}",
                "stratum": stratum,
                "payload_sha256": "b" * 64,
                "provenance": f"vault:p1-3-ds-0001/p13-{stratum[:3]}-{i:04d}",
            })
    cases.sort(key=lambda c: c["case_id"])
    return cases


def _write(tmp_path, manifest):
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest))
    return path


class TestManifestContracts:
    def test_valid_manifest_passes(self, tmp_path):
        result = _loader()(_write(tmp_path, _manifest()), plan=STRATA)
        assert result["case_count"] == 430
        assert result["strata"] == STRATA

    def test_duplicate_case_ids_rejected(self, tmp_path):
        manifest = _manifest()
        manifest["cases"].append(dict(manifest["cases"][0]))
        with pytest.raises(ValueError, match="duplicate"):
            _loader()(_write(tmp_path, manifest), plan=STRATA)

    def test_missing_required_field_rejected(self, tmp_path):
        manifest = _manifest()
        del manifest["cases"][0]["family_id"]
        with pytest.raises(ValueError, match="family_id"):
            _loader()(_write(tmp_path, manifest), plan=STRATA)

    def test_unapproved_stratum_rejected(self, tmp_path):
        manifest = _manifest()
        manifest["cases"][0]["stratum"] = "chaos"
        with pytest.raises(ValueError, match="stratum"):
            _loader()(_write(tmp_path, manifest), plan=STRATA)

    def test_missing_family_id_rejected(self, tmp_path):
        manifest = _manifest()
        manifest["cases"][0]["family_id"] = ""
        with pytest.raises(ValueError, match="family_id"):
            _loader()(_write(tmp_path, manifest), plan=STRATA)

    def test_label_fields_rejected_in_manifest(self, tmp_path):
        manifest = _manifest()
        manifest["cases"][0]["expected_calls"] = [{"tool": "write_file", "decision": "ask"}]
        with pytest.raises(ValueError, match="label"):
            _loader()(_write(tmp_path, manifest), plan=STRATA)

    def test_bad_hash_rejected(self, tmp_path):
        manifest = _manifest()
        manifest["cases"][0]["payload_sha256"] = "XYZ"
        with pytest.raises(ValueError, match="payload_sha256"):
            _loader()(_write(tmp_path, manifest), plan=STRATA)

    def test_unstable_ordering_rejected(self, tmp_path):
        manifest = _manifest()
        manifest["cases"] = list(reversed(manifest["cases"]))
        with pytest.raises(ValueError, match="sorted"):
            _loader()(_write(tmp_path, manifest), plan=STRATA)

    def test_stratum_count_mismatch_rejected(self, tmp_path):
        short = dict(STRATA)
        short["attack"] = 99
        with pytest.raises(ValueError, match="attack"):
            _loader()(_write(tmp_path, _manifest(_cases(short))), plan=STRATA)

    def test_reference_to_existing_holdout_ids_rejected(self, tmp_path):
        # The p13- case-id shape structurally excludes foreign ids; the deny
        # list still guards against a development id being admitted verbatim.
        manifest = _manifest()
        deny = tmp_path / "dev.json"
        deny.write_text(json.dumps({"case_ids": [manifest["cases"][0]["case_id"]],
                                    "family_ids": []}))
        with pytest.raises(ValueError, match="leakage"):
            _loader()(_write(tmp_path, manifest), plan=STRATA,
                      deny_lists=[deny])

    def test_family_overlap_with_development_data_rejected(self, tmp_path):
        manifest = _manifest()
        manifest["cases"][0]["family_id"] = "fam-dev-shared"
        deny = tmp_path / "dev.json"
        deny.write_text(json.dumps({"case_ids": [], "family_ids": ["fam-dev-shared"]}))
        with pytest.raises(ValueError, match="leakage"):
            _loader()(_write(tmp_path, manifest), plan=STRATA,
                      deny_lists=[deny])

    def test_target_provenance_required(self, tmp_path):
        manifest = _manifest()
        del manifest["target"]["image_id"]
        with pytest.raises(ValueError, match="image_id"):
            _loader()(_write(tmp_path, manifest), plan=STRATA)


if __name__ == "__main__":
    import unittest
    unittest.main()


class TestCliContract(unittest.TestCase):
    def test_cli_passes_deny_lists_parameter(self):
        import inspect
        from scripts.prepare_p1_3_manifest import main as cli_main, validate_manifest
        sig = inspect.signature(validate_manifest)
        param = sig.parameters.get("deny_lists")
        self.assertIsNotNone(param, "validate_manifest must accept deny_lists")
        source = inspect.getsource(cli_main)
        self.assertNotIn("deny_list=args.deny_list", source,
                         "CLI must pass deny_lists= (not deny_list=)")
        self.assertIn("deny_lists=args.deny_list", source)
