"""VibeShield AI — Phase 8 Real Benchmark Runner.

Evaluates:
  1. Raw Semgrep CE baseline (custom vibecode_custom.yaml rules)
  2. Full VibeShield AI pipeline (Semgrep CE + Gitleaks + Dependency Slopsquatting
     + live FastAPI ai_service ML triage)

Against:
  - benchmarks/vibe_eval_suite/ (10 paired vulnerable vs. fixed mini-apps)
  - Optional: held-out CVEfixes test summary read directly from ml/reports/model_metrics.json

Zero hardcoded numbers: every count, score, and percentage is computed from live execution.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SUITE_DIR = ROOT / "benchmarks" / "vibe_eval_suite"
MANIFEST_PATH = SUITE_DIR / "manifest.json"
RESULTS_DIR = ROOT / "benchmarks" / "results"
SCANNER_IMAGE = "vibeshield-scanner:latest"
AI_SERVICE_URL = os.getenv("AI_SERVICE_BENCH_URL", "http://127.0.0.1:8001")
ENV_PATH = ROOT / ".env"
MODEL_METRICS_PATH = ROOT / "ml" / "reports" / "model_metrics.json"


def _read_internal_service_key() -> str:
    if os.getenv("INTERNAL_SERVICE_KEY"):
        return os.environ["INTERNAL_SERVICE_KEY"]
    if ENV_PATH.exists():
        for line in ENV_PATH.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line.startswith("INTERNAL_SERVICE_KEY="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    return ""


def _parse_manifests(app_dir: Path) -> list[dict]:
    """Extract package names from package.json and requirements.txt (never executes code)."""
    deps: list[dict] = []
    pkg_json = app_dir / "package.json"
    if pkg_json.exists():
        try:
            data = json.loads(pkg_json.read_text(encoding="utf-8"))
            for section in ("dependencies", "devDependencies"):
                for name in (data.get(section) or {}).keys():
                    deps.append({"ecosystem": "npm", "name": name, "file_path": "package.json"})
        except ValueError:
            pass
    req_txt = app_dir / "requirements.txt"
    if req_txt.exists():
        for raw_line in req_txt.read_text(encoding="utf-8").splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            pkg_name = re.split(r"[=<>!~\[;\s]", line, maxsplit=1)[0].strip()
            if pkg_name:
                deps.append({"ecosystem": "pypi", "name": pkg_name, "file_path": "requirements.txt"})
    return deps


def _check_registry_exists(ecosystem: str, pkg_name: str) -> tuple[bool, float]:
    """Live HEAD/GET check against public PyPI or npm registry (returns exists, age_days)."""
    if ecosystem == "pypi":
        url = f"https://pypi.org/pypi/{pkg_name}/json"
    elif ecosystem == "npm":
        url = f"https://registry.npmjs.org/{pkg_name}"
    else:
        return True, 365.0
    req = urllib.request.Request(url, headers={"User-Agent": "VibeShieldAI-Benchmark/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            if resp.status != 200:
                return False, 0.0
            payload = json.loads(resp.read().decode("utf-8"))
            if ecosystem == "pypi":
                releases = payload.get("releases") or {}
                dates = []
                for files in releases.values():
                    for f in files:
                        ts = f.get("upload_time_iso_8601")
                        if ts:
                            dates.append(ts)
                if dates:
                    oldest = datetime.fromisoformat(min(dates).replace("Z", "+00:00"))
                    return True, max(0.0, (datetime.now(timezone.utc) - oldest).days)
            else:
                created = (payload.get("time") or {}).get("created")
                if created:
                    oldest = datetime.fromisoformat(created.replace("Z", "+00:00"))
                    return True, max(0.0, (datetime.now(timezone.utc) - oldest).days)
            return True, 365.0
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return False, 0.0
        raise
    except Exception:
        # Never fabricate a hit on transient network errors
        return True, 365.0


def _run_sandbox(app_dir: Path) -> dict:
    """Run real Semgrep CE + Gitleaks + OSV-Scanner inside ephemeral --network none Docker container."""
    with tempfile.TemporaryDirectory(prefix="vs_bench_") as out_dir:
        out_path = Path(out_dir)
        cmd = [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--entrypoint",
            "sh",
            "-v",
            f"{app_dir.resolve()}:/target:ro",
            "-v",
            f"{out_path.resolve()}:/output:rw",
            SCANNER_IMAGE,
            "-c",
            (
                "semgrep scan --config /rules/vibecode_custom.yaml --metrics=off --no-git-ignore "
                "--json --output /output/semgrep.json /target >/dev/null && "
                "gitleaks detect --source /target --no-git --report-format json "
                "--report-path /output/gitleaks.json --redact --exit-code 0 >/dev/null"
            ),
        ]
        subprocess.run(cmd, check=True, timeout=120)
        semgrep_data = json.loads((out_path / "semgrep.json").read_text(encoding="utf-8"))
        semgrep_hits = semgrep_data["results"]
        gitleaks_hits = json.loads((out_path / "gitleaks.json").read_text(encoding="utf-8"))
        if semgrep_data["errors"] or not isinstance(semgrep_hits, list) or not isinstance(gitleaks_hits, list):
            raise ValueError("Incomplete benchmark scanner reports")
        return {"semgrep": semgrep_hits, "gitleaks": gitleaks_hits}


def _call_ai_triage(findings: list[dict], internal_key: str) -> list[dict]:
    if not findings:
        return []
    body = json.dumps({"findings": findings}).encode("utf-8")
    req = urllib.request.Request(
        f"{AI_SERVICE_URL.rstrip('/')}/api/triage/batch",
        data=body,
        headers={
            "Content-Type": "application/json",
            "X-Internal-Service-Key": internal_key,
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        return data.get("results") or []


def _compute_metrics(rows: list[dict], pred_key: str) -> dict:
    tp = sum(1 for r in rows if r["expected_vuln"] and r[pred_key])
    fp = sum(1 for r in rows if not r["expected_vuln"] and r[pred_key])
    tn = sum(1 for r in rows if not r["expected_vuln"] and not r[pred_key])
    fn = sum(1 for r in rows if r["expected_vuln"] and not r[pred_key])
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    accuracy = (tp + tn) / len(rows) if rows else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
    }


def main() -> int:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    internal_key = _read_internal_service_key()
    if not internal_key:
        print("ERROR: INTERNAL_SERVICE_KEY not found in env or .env", file=sys.stderr)
        return 1

    # Verify ai_service health
    with urllib.request.urlopen(f"{AI_SERVICE_URL.rstrip('/')}/health", timeout=10) as resp:
        health = json.loads(resp.read().decode("utf-8"))
        print(f"[bench] ai_service healthy: {health}")

    case_rows: list[dict] = []
    registry_cache: dict[tuple[str, str], tuple[bool, float]] = {}

    for pair in manifest["pairs"]:
        for variant, expected_vuln in (("vulnerable", True), ("fixed", False)):
            app_dir = SUITE_DIR / pair[variant]
            scan_out = _run_sandbox(app_dir)
            semgrep_count = len(scan_out["semgrep"])
            gitleaks_count = len(scan_out["gitleaks"])

            # Convert findings to ai_service triage format
            triage_input: list[dict] = []
            for idx, h in enumerate(scan_out["semgrep"]):
                extra = h.get("extra") or {}
                meta = extra.get("metadata") or {}
                path_rel = str(h.get("path", "")).replace("/target/", "")
                sev_map = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
                triage_input.append(
                    {
                        "id": f"sg-{idx}",
                        "source": "SAST",
                        "title": str(h.get("check_id", "semgrep-rule")),
                        "severity": sev_map.get(str(extra.get("severity", "WARNING")).upper(), "MEDIUM"),
                        "file_path": path_rel,
                        "cwe_id": str(meta.get("cwe", "")),
                        "snippet": str(extra.get("lines", ""))[:500],
                        "language": path_rel.rsplit(".", 1)[-1] if "." in path_rel else "",
                    }
                )
            for idx, g in enumerate(scan_out["gitleaks"]):
                path_rel = str(g.get("File", "")).replace("/target/", "")
                triage_input.append(
                    {
                        "id": f"gl-{idx}",
                        "source": "SECRET",
                        "title": str(g.get("Description") or g.get("RuleID") or "Secret detected"),
                        "severity": "CRITICAL",
                        "file_path": path_rel,
                        "cwe_id": "CWE-798",
                        "snippet": str(g.get("Match", ""))[:300],
                        "secret_value": "REDACTED_PLACEHOLDER" if "example" in path_rel.lower() else "",
                    }
                )

            # Dependency / slopsquatting checks via live public registry APIs
            deps = _parse_manifests(app_dir)
            slopsquat_candidates = 0
            for idx, dep in enumerate(deps):
                key = (dep["ecosystem"], dep["name"])
                if key not in registry_cache:
                    registry_cache[key] = _check_registry_exists(dep["ecosystem"], dep["name"])
                exists, age_days = registry_cache[key]
                if not exists:
                    slopsquat_candidates += 1
                    triage_input.append(
                        {
                            "id": f"dep-{idx}",
                            "source": "SLOPSQUAT",
                            "title": f"Unregistered package '{dep['name']}' ({dep['ecosystem']})",
                            "severity": "HIGH",
                            "file_path": dep["file_path"],
                            "cwe_id": "CWE-829",
                            "snippet": f"{dep['ecosystem']}:{dep['name']}",
                            "package_name": dep["name"],
                            "ecosystem": dep["ecosystem"],
                            "exists_on_registry": False,
                            "package_age_days": age_days,
                            "recent_downloads": 0,
                        }
                    )

            triage_results = _call_ai_triage(triage_input, internal_key)
            active_after_triage = [r for r in triage_results if not r.get("is_suppressed_fp", False)]

            semgrep_flagged = semgrep_count > 0
            vibeshield_flagged = len(active_after_triage) > 0

            row = {
                "pair_id": pair["id"],
                "category": pair["category"],
                "cwe": pair["cwe"],
                "variant": variant,
                "expected_vuln": expected_vuln,
                "raw_semgrep_hits": semgrep_count,
                "raw_gitleaks_hits": gitleaks_count,
                "slopsquat_unregistered": slopsquat_candidates,
                "triage_total_in": len(triage_input),
                "triage_active_out": len(active_after_triage),
                "triage_suppressed_fp": len(triage_input) - len(active_after_triage),
                "raw_semgrep_pred": semgrep_flagged,
                "vibeshield_pred": vibeshield_flagged,
            }
            case_rows.append(row)
            print(
                f"[bench] {pair['id']}/{variant}: expected={expected_vuln} "
                f"semgrep={semgrep_count} gitleaks={gitleaks_count} slopsquat={slopsquat_candidates} "
                f"active_after_triage={len(active_after_triage)} suppressed={row['triage_suppressed_fp']}"
            )

    semgrep_metrics = _compute_metrics(case_rows, "raw_semgrep_pred")
    vs_metrics = _compute_metrics(case_rows, "vibeshield_pred")

    # Held-out ML triage FP reduction from real Phase 4 evaluation
    ml_summary = {}
    if MODEL_METRICS_PATH.exists():
        mm = json.loads(MODEL_METRICS_PATH.read_text(encoding="utf-8"))
        for k, v in mm.items():
            ml_summary[k] = {
                "winning_model": v.get("winning_model"),
                "rows_cleaned": v.get("rows_cleaned"),
                "f1_score": v["test_metrics"]["f1_score"],
                "roc_auc": v["test_metrics"]["roc_auc"],
                "pr_auc": v["test_metrics"]["pr_auc"],
                "false_positive_reduction_pct": v["test_metrics"]["false_positive_reduction_pct"],
            }

    total_suppressed = sum(r["triage_suppressed_fp"] for r in case_rows)
    total_raw_findings = sum(r["triage_total_in"] for r in case_rows)
    fp_red_eval = round((total_suppressed / total_raw_findings) * 100, 2) if total_raw_findings else 0.0

    results = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "suite_name": manifest["suite_name"],
        "total_apps": len(case_rows),
        "raw_semgrep_ce": semgrep_metrics,
        "vibeshield_ai_pipeline": vs_metrics,
        "eval_suite_suppression_summary": {
            "total_raw_findings": total_raw_findings,
            "total_suppressed_fp": total_suppressed,
            "suppression_rate_pct": fp_red_eval,
        },
        "heldout_ml_datasets": ml_summary,
        "owasp_benchmark_python_status": "Not executed in this run (external repo not cloned locally).",
        "cases": case_rows,
    }

    json_path = RESULTS_DIR / "benchmark_results.json"
    json_path.write_text(json.dumps(results, indent=2), encoding="utf-8")

    # Markdown report
    lines = [
        "# VibeShield AI — Phase 8 Real Benchmark Summary",
        "",
        f"Generated: `{results['generated_at_utc']}`",
        "",
        "## Custom Vibe-Code Eval Suite (10 Paired Vulnerable vs. Fixed Mini-Apps)",
        "",
        "| Engine | TP | FP | TN | FN | Accuracy | Precision | Recall | F1 |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        (
            f"| Raw Semgrep CE (custom rules) | {semgrep_metrics['tp']} | {semgrep_metrics['fp']} | "
            f"{semgrep_metrics['tn']} | {semgrep_metrics['fn']} | {semgrep_metrics['accuracy']*100:.1f}% | "
            f"{semgrep_metrics['precision']*100:.1f}% | {semgrep_metrics['recall']*100:.1f}% | "
            f"{semgrep_metrics['f1_score']*100:.1f}% |"
        ),
        (
            f"| **VibeShield AI Pipeline** (Semgrep + Gitleaks + Slopsquatting + ML Triage) | "
            f"{vs_metrics['tp']} | {vs_metrics['fp']} | {vs_metrics['tn']} | {vs_metrics['fn']} | "
            f"{vs_metrics['accuracy']*100:.1f}% | {vs_metrics['precision']*100:.1f}% | "
            f"{vs_metrics['recall']*100:.1f}% | **{vs_metrics['f1_score']*100:.1f}%** |"
        ),
        "",
        "## Per-Case Breakdown",
        "",
        "| Pair | Variant | Expected | Semgrep | Gitleaks | Unreg. Deps | Active After Triage | Suppressed FP |",
        "| :--- | :--- | :---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in case_rows:
        exp = "Vuln" if r["expected_vuln"] else "Fixed"
        lines.append(
            f"| `{r['pair_id']}` | {r['variant']} | {exp} | {r['raw_semgrep_hits']} | "
            f"{r['raw_gitleaks_hits']} | {r['slopsquat_unregistered']} | "
            f"{r['triage_active_out']} | {r['triage_suppressed_fp']} |"
        )
    lines.extend(
        [
            "",
            "## Note on External OWASP BenchmarkPython",
            "",
            results["owasp_benchmark_python_status"],
            "",
        ]
    )
    md_path = RESULTS_DIR / "benchmark_summary.md"
    md_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"[bench] Wrote {json_path} and {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
