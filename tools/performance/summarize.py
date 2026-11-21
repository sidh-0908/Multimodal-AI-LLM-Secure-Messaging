"""Summarize captured measurements without re-running or rounding away regressions."""
from __future__ import annotations

import hashlib
import importlib.metadata
import json
from pathlib import Path
import statistics

ROOT = Path(__file__).resolve().parents[2]
ARTIFACTS = ROOT / ".validation-performance"
BASELINE = ARTIFACTS / "before-source"


def read(relative):
    return json.loads((ARTIFACTS / relative).read_text(encoding="utf-8-sig"))


def optional_read(relative):
    return read(relative) if (ARTIFACTS / relative).is_file() else None


def summarize_samples(data):
    groups = {}
    for sample in data["samples"]:
        groups.setdefault(sample["operation"], []).append(sample)
    return [
        {
            "operation": operation,
            "n": len(group),
            "median_ms": statistics.median(sample["ms"] for sample in group),
        }
        for operation, group in groups.items()
    ]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def collect_sources(base):
    paths = set()
    for directory in ("ai_engine", "backend", "frontend/src", "frontend/tests", "tools/performance"):
        folder = base / directory
        if folder.exists():
            for path in folder.rglob("*"):
                relative = path.relative_to(base)
                if not path.is_file() or any(part in {"venv", "node_modules", "__pycache__", ".secrets"} for part in relative.parts):
                    continue
                if path.suffix in {".py", ".ts", ".tsx", ".mjs", ".ps1", ".css"}:
                    paths.add(relative)
    for name in (".gitignore", "backend/requirements.txt", "frontend/package.json", "frontend/package-lock.json", "frontend/vite.config.ts"):
        path = base / name
        if path.is_file():
            paths.add(path.relative_to(base))
    return paths


def main():
    baseline = read("before-source/.bench/measurements.json")
    after = read("final/measurements.json")
    operations = dict.fromkeys(sample["operation"] for sample in baseline["samples"] + after["samples"])
    samples = []
    for operation in operations:
        groups = [[sample for sample in data["samples"] if sample["operation"] == operation] for data in (baseline, after)]
        samples.append({"operation": operation, **{
            f"{name}_{field}": value
            for name, group in zip(("before", "after"), groups)
            for field, value in (("median_ms", statistics.median(sample["ms"] for sample in group) if group else None), ("n", len(group)))
        }})
    old_sources, new_sources = collect_sources(BASELINE), collect_sources(ROOT)
    modified, added, css = [], [], []
    for relative in sorted(old_sources | new_sources):
        before, current = BASELINE / relative, ROOT / relative
        if relative.suffix == ".css" and before.exists() and current.exists():
            css.append({"file": relative.as_posix(), "identical": digest(before) == digest(current)})
        if relative in old_sources and relative in new_sources and digest(before) != digest(current):
            modified.append(relative.as_posix())
        elif relative in new_sources and relative not in old_sources:
            added.append(relative.as_posix())
    application_hash = digest(ROOT / "database/secure_messaging.db")
    original_hash = read("application-database-before.json")
    if isinstance(original_hash, dict):
        original_hash = original_hash.get("sha256", original_hash.get("hash", original_hash.get("Hash")))
    result = {
        "measurement_scope": "Local development browser, isolated synthetic workload; navigation/startup n=1, API n=10, delivery n=5. Final run overlaps offline backend regression CPU work.",
        "samples": samples,
        "before_idle": next(sample for sample in baseline["samples"] if sample["operation"] == "idle_11s_api_requests"),
        "after_idle": next(sample for sample in after["samples"] if sample["operation"] == "idle_11s_api_requests"),
        "query_before": read("query-before.json"),
        "query_after": read("current-query.json"),
        "css": css,
        "all_css_unchanged": bool(css) and all(item["identical"] for item in css),
        "ai_engine_unchanged": not any(name.startswith("ai_engine/") for name in modified + added),
        "modified_files": modified,
        "files_without_baseline_copy": added,
        "application_database_sha256": application_hash,
        "application_database_unchanged": isinstance(original_hash, str) and application_hash.lower() == original_hash.lower(),
        "installed_versions": {name: importlib.metadata.version(name) for name in ("wsproto", "uvicorn", "fastapi")},
        "browser_measurement_passed": after.get("passed"),
        "browser_runtime_errors": after.get("errors", []),
    }
    quiet = optional_read("quiet-final/measurements.json")
    if quiet:
        result["supplementary_quiet_development_run"] = {
            "artifact": "quiet-final/measurements.json",
            "scope": "Additional development run; startup/navigation n=1. Does not replace the original comparison or establish repeated production performance.",
            "passed": quiet.get("passed"),
            "samples": summarize_samples(quiet),
            "runtime_errors": quiet.get("errors", []),
        }
    dependency_profiles = {
        phase: optional_read(f"continuation-dev-{phase}/icon-loading.json")
        for phase in ("before", "after")
    }
    if all(dependency_profiles.values()):
        result["development_icon_loading"] = dependency_profiles
    production = optional_read("continuation-production/loading-profile.json")
    if production:
        result["production_loading"] = {
            key: production.get(key)
            for key in ("label", "methodology", "requested_runs", "completed_runs", "passed", "summaries", "runtime_errors", "http_errors", "error")
        }
    (ARTIFACTS / "final-comparison.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in result.items() if key not in {"css", "query_before", "query_after"}}))


if __name__ == "__main__":
    main()
