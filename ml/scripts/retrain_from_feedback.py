"""Active Learning Retraining Script from PostgreSQL FindingFeedback labels.

Reads user-confirmed labels from `scans_findingfeedback` joined with `scans_finding`:
  - CONFIRMED_TP / FIXED -> 1
  - FALSE_POSITIVE       -> 0

Refuses to overwrite production artifacts if fewer than `--min-samples` rows
exist (default 20), ensuring small noisy feedback batches never degrade models.

Usage:
    python ml/scripts/retrain_from_feedback.py --min-samples 20
    python ml/scripts/retrain_from_feedback.py --feedback-csv path.csv --out-artifact tmp.joblib
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

ML_DIR = Path(__file__).resolve().parent.parent
PROCESSED_DIR = ML_DIR / "data" / "processed"
ARTIFACTS_DIR = ML_DIR / "artifacts"
LOG_PATH = ML_DIR / "reports" / "retrain_log.json"

TEST_FILE_RE = re.compile(r"(?i)(test|spec|__tests__|mock|fixture)")
CONFIG_FILE_RE = re.compile(r"(?i)(config|settings|\.env|\.ini|\.ya?ml|\.json|\.toml)")
COMPLEXITY_RE = re.compile(r"\b(if|elif|else|for|while|except|catch|case|&&|\|\||\?)\b")
SANITIZE_RE = re.compile(
    r"(?i)(escape|sanitize|DOMPurify|bleach|parameteriz|prepare|validator|csrf|hmac|hashlib|bcrypt|argon2)"
)
AUTH_DEC_RE = re.compile(
    r"(?i)(login_required|permission_required|IsAuthenticated|require_auth|verifyToken|jwt|owner=|user=)"
)
SEV_TO_CVSS = {"LOW": 3.0, "INFO": 2.0, "MEDIUM": 5.5, "HIGH": 7.5, "CRITICAL": 9.3}


def _load_feedback_from_postgres() -> pd.DataFrame:
    import psycopg

    with psycopg.connect(
        host=os.getenv("POSTGRES_HOST", "127.0.0.1"),
        port=int(os.getenv("POSTGRES_PORT", "5433")),
        dbname=os.getenv("POSTGRES_DB", "vibeshield"),
        user=os.getenv("POSTGRES_USER", "vibeshield"),
        password=os.getenv("POSTGRES_PASSWORD", ""),
    ) as conn:
        query = """
            SELECT fb.label AS fb_label,
                   f.source, f.severity, f.cwe_id, f.file_path, f.redacted_snippet
            FROM scans_findingfeedback fb
            JOIN scans_finding f ON f.id = fb.finding_id
            WHERE f.source IN ('SAST', 'DEP', 'URL');
        """
        rows = conn.execute(query).fetchall()
    cols = ["fb_label", "source", "severity", "cwe_id", "file_path", "redacted_snippet"]
    return pd.DataFrame(rows, columns=cols)


def _featurize_feedback(df_fb: pd.DataFrame, iqr_bounds: dict | None = None) -> pd.DataFrame:
    bounds = iqr_bounds or {}
    records = []
    for _, r in df_fb.iterrows():
        raw_lbl = str(r.get("fb_label", "")).upper()
        if raw_lbl not in {"CONFIRMED_TP", "FIXED", "FALSE_POSITIVE"}:
            continue
        label = 0 if raw_lbl == "FALSE_POSITIVE" else 1
        snippet = str(r.get("redacted_snippet", "") or "")
        fp = str(r.get("file_path", "") or "")
        sev = str(r.get("severity", "MEDIUM")).upper()
        cwe = str(r.get("cwe_id", "UNKNOWN") or "UNKNOWN").upper()
        ext = Path(fp).suffix.lower()
        lang = "python" if ext == ".py" else "javascript" if ext in {".js", ".jsx"} else "typescript" if ext in {".ts", ".tsx"} else "unknown"
        lines = snippet.splitlines() or [""]
        comment_lines = sum(1 for ln in lines if ln.strip().startswith(("#", "//", "/*", "*")))

        def _clip_log(col: str, raw_val: float) -> float:
            val = float(raw_val)
            if col in bounds:
                lo, hi = bounds[col]
                val = max(float(lo), min(float(hi), val))
            return float(np.log1p(max(0.0, val)))

        records.append(
            {
                "label": label,
                "language": lang,
                "cwe_family": cwe if cwe.startswith("CWE-") else "OTHER",
                "is_test_file": int(bool(TEST_FILE_RE.search(fp))),
                "is_example_or_mock": int(bool(re.search(r"(?i)(example|sample|mock|demo)", fp))),
                "is_config_file": int(bool(CONFIG_FILE_RE.search(fp))),
                "code_line_count": _clip_log("code_line_count", len(lines)),
                "cyclomatic_complexity_est": _clip_log("cyclomatic_complexity_est", 1 + len(COMPLEXITY_RE.findall(snippet))),
                "comment_ratio": _clip_log("comment_ratio", comment_lines / max(1, len(lines))),
                "has_sanitization_call": int(bool(SANITIZE_RE.search(snippet))),
                "has_auth_decorator": int(bool(AUTH_DEC_RE.search(snippet))),
                "cvss_score": SEV_TO_CVSS.get(sev, 5.5),
            }
        )
    return pd.DataFrame(records)


def retrain_from_feedback(
    *,
    feedback_csv: Path | None = None,
    min_samples: int = 20,
    out_artifact: Path | None = None,
    base_csv: Path | None = None,
    base_artifact: Path | None = None,
) -> dict:
    df_raw_fb = (
        pd.read_csv(feedback_csv) if feedback_csv is not None else _load_feedback_from_postgres()
    )
    count = len(df_raw_fb)
    if count < min_samples:
        report = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "status": "skipped_insufficient_feedback",
            "feedback_rows": count,
            "min_samples_required": min_samples,
        }
        print(f"[skip] Only {count} feedback rows available (< {min_samples}); leaving production model unchanged.")
        return report

    b_csv = base_csv or (PROCESSED_DIR / "cvefixes_triage_processed.csv")
    b_art = base_artifact or (ARTIFACTS_DIR / "cvefixes_triage_model.joblib")
    bundle = joblib.load(b_art)
    feat_cols: list[str] = bundle["feature_columns"]
    pipe = bundle["pipeline"]

    df_fb = _featurize_feedback(df_raw_fb, iqr_bounds=bundle.get("iqr_bounds", {}))
    if df_fb.empty or df_fb["label"].nunique() < 2:
        report = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "status": "skipped_single_class_feedback",
            "feedback_rows": len(df_fb),
        }
        print("[skip] Feedback contains only a single class; need both TP and FP labels to retrain.")
        return report

    df_base = pd.read_csv(b_csv)
    combined = pd.concat([df_base[feat_cols + ["label"]], df_fb[feat_cols + ["label"]]], ignore_index=True)

    X_train, X_test, y_train, y_test = train_test_split(
        combined[feat_cols],
        combined["label"].astype(int).values,
        test_size=0.20,
        stratify=combined["label"].astype(int).values,
        random_state=42,
    )
    pipe.fit(X_train, y_train)
    preds = (pipe.predict_proba(X_test)[:, 1] >= 0.5).astype(int)

    metrics = {
        "precision": round(float(precision_score(y_test, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, preds, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, preds, zero_division=0)), 4),
    }

    target_path = out_artifact or b_art
    target_path.parent.mkdir(parents=True, exist_ok=True)
    bundle["pipeline"] = pipe
    joblib.dump(bundle, target_path)

    report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "status": "retrained",
        "feedback_rows_used": len(df_fb),
        "total_training_rows": len(X_train),
        "metrics": metrics,
        "artifact_saved": str(target_path),
    }
    print(f"[done] Retrained on {len(X_train)} rows (+{len(df_fb)} feedback) | F1={metrics['f1_score']} -> {target_path}")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Retrain VibeShield triage model from active-learning feedback.")
    parser.add_argument("--feedback-csv", type=Path, default=None, help="Optional CSV export instead of Postgres.")
    parser.add_argument("--min-samples", type=int, default=20, help="Minimum feedback rows required to retrain.")
    parser.add_argument("--out-artifact", type=Path, default=None, help="Optional alternate .joblib output path.")
    args = parser.parse_args()

    report = retrain_from_feedback(
        feedback_csv=args.feedback_csv,
        min_samples=args.min_samples,
        out_artifact=args.out_artifact,
    )
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    LOG_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
