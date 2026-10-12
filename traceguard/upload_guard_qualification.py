"""Deterministic synthetic workload profiles for upload-guard qualification."""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Iterable


@dataclass(frozen=True)
class QualificationProfile:
    name: str
    principals: int
    concurrency: int
    uploads: int
    responses: int
    response_bytes: int
    memory: str
    bufsize: int = 1_310_720
    keepalive: bool = True
    description: str = ""
    kind: str = "combined"


PROFILES: tuple[QualificationProfile, ...] = (
    QualificationProfile("single-principal", 1, 16, 16, 48, 65_536, "384m",
                         description="single identity concentration boundary"),
    QualificationProfile("balanced-multiprincipal", 8, 16, 16, 64, 65_536, "384m",
                         description="traffic distributed across eight identities"),
    QualificationProfile("burst-16-principal", 16, 16, 16, 64, 65_536, "384m",
                         description="higher identity cardinality control"),
    QualificationProfile("response-backpressure", 8, 32, 64, 64, 4_194_304, "512m",
                         keepalive=False, description="slow large responses", kind="backpressure"),
    QualificationProfile("memory-screen-256m", 2, 16, 100, 0, 0, "256m",
                         keepalive=False, description="incomplete upload memory screen", kind="uploads"),
)


def profile(name: str) -> QualificationProfile:
    for item in PROFILES:
        if item.name == name:
            return item
    raise KeyError(f"unknown qualification profile: {name}")


def build_plan(names: Iterable[str] | None = None, repeats: int = 3) -> dict[str, Any]:
    if type(repeats) is not int or repeats < 1 or repeats > 20:
        raise ValueError("repeats must be between 1 and 20")
    selected = [profile(name) for name in (names or [p.name for p in PROFILES])]
    runs = []
    for item in selected:
        for trial in range(1, repeats + 1):
            if item.kind == "backpressure":
                command = [
                    "python", "reports/container-boundary-diagnostic/response_backpressure.py",
                    "--combined", "--memory", item.memory, "--bufsize", str(item.bufsize),
                ]
                report_path = f"reports/upload-guard-combined-pressure-{item.memory}-20260922.json"
            else:
                command = [
                    "python", "reports/container-boundary-diagnostic/full_app.py",
                    "--guard-memory", item.memory, "--guard-bufsize", str(item.bufsize),
                    "--report-suffix", f"qualification-{item.name}-{trial}",
                ]
                if item.kind == "uploads":
                    command += ["--load", str(item.uploads)]
                    suffix = f"load-{item.uploads}"
                else:
                    command += [
                        "--combined-load", "--combined-uploads", str(item.uploads),
                        "--combined-responses", str(item.responses),
                        "--combined-principals", str(item.principals),
                        "--combined-response-bytes", str(item.response_bytes),
                    ]
                    suffix = "combined-load"
                report_path = f"reports/upload-guard-full-app-{suffix}-qualification-{item.name}-{trial}-20260922.json"
            runs.append({"profile": asdict(item), "trial": trial,
                         "command": command, "report_path": report_path, "status": "planned"})
    return {
        "schema_version": "upload_guard_synthetic_qualification.v1",
        "qualification_type": "synthetic_envelope",
        "production_qualification": False,
        "assumptions": [
            "Profiles are deterministic workload models, not production traffic.",
            "Results apply only to recorded images, host, Compose model and parameters.",
            "A passed envelope does not establish a production SLA or capacity limit.",
        ],
        "runs": runs,
    }


def merge_results(plan: dict[str, Any], results: Iterable[dict[str, Any]]) -> dict[str, Any]:
    rows = list(results)
    by_profile: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        by_profile.setdefault(str(row.get("profile", "unknown")), []).append(row)
    summary = {}
    for name, group in by_profile.items():
        p95 = [r["p95_ms"] for r in group if isinstance(r.get("p95_ms"), (int, float))]
        failcnt = [
            value for r in group
            if isinstance((value := r.get("memory_failcnt")), (int, float))
        ]
        summary[name] = {
            "trials": len(group),
            "passed": all(r.get("passed") is True and not r.get("error") for r in group),
            "max_p95_ms": max(p95) if p95 else None,
            "max_memory_failcnt": max(failcnt) if failcnt else None,
        }
    output = dict(plan)
    output["runs"] = rows
    output["summary"] = summary
    output["synthetic_envelope_passed"] = bool(rows) and all(v["passed"] for v in summary.values())
    return output


def execute_plan(plan: dict[str, Any], *, root: Path) -> dict[str, Any]:
    results = []
    for run in plan["runs"]:
        path = root / run["report_path"]
        completed = subprocess.run(run["command"], cwd=root, capture_output=True, text=True)
        raw = json.loads(path.read_text()) if path.exists() else {}
        memory = raw.get("memory_after_load") or raw.get("memory_after") or raw.get("memory_during_load") or {}
        result = {
            "profile": run["profile"]["name"],
            "trial": run["trial"],
            "passed": completed.returncode == 0 and raw.get("passed") is True,
            "exit_code": completed.returncode,
            "report_path": run["report_path"],
            "p95_ms": (raw.get("p95") or {}).get("p95_ms"),
            "memory_failcnt": memory.get("failcnt"),
            "error": raw.get("error_type") or ("missing_report" if not raw else None),
        }
        results.append(result)
    return merge_results(plan, results)


def write_plan(path: str | Path, names: Iterable[str] | None = None, repeats: int = 3) -> dict[str, Any]:
    result = build_plan(names, repeats)
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(result, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    return result
