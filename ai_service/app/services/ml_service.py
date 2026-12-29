"""ML inference service loading trained .joblib pipelines from ml/artifacts/.

Applies each bundle's saved `iqr_bounds` clipping and `np.log1p()` transform
on `skewed_log1p_cols` before calling `predict_proba()` so out-of-range inputs
never saturate linear models.
"""

from __future__ import annotations

import logging
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

logger = logging.getLogger(__name__)

DEFAULT_SUPPRESS_THRESHOLD = 0.30

_TEST_FILE_RE = re.compile(r"(?i)(test|spec|__tests__|mock|fixture)")
_CONFIG_FILE_RE = re.compile(r"(?i)(config|settings|\.env|\.ini|\.ya?ml|\.json|\.toml)")
_SANITIZE_RE = re.compile(
    r"(?i)(escape|sanitize|DOMPurify|bleach|parameteriz|prepare|validator|csrf|hmac|hashlib|bcrypt|argon2|encodeURIComponent)"
)
_AUTH_DEC_RE = re.compile(
    r"(?i)(login_required|permission_required|IsAuthenticated|require_auth|verifyToken|jwt|auth_middleware|user=request\.user|owner=)"
)
_COMPLEXITY_RE = re.compile(r"\b(if|elif|else|for|while|except|catch|case|&&|\|\||\?)\b")
_PLACEHOLDER_RE = re.compile(
    r"(?i)(example|dummy|changeme|placeholder|your[_-]?|sample|fake|mock|test|xxxx|0000|1234|todo|replace)"
)
_SECRET_VAR_RE = re.compile(
    r"(?i)\b(api[_-]?key|secret|token|password|passwd|pwd|auth|private[_-]?key|credential|access[_-]?key)\b"
)
_BUZZWORD_RE = re.compile(r"(?i)^(py-|auto-|easy-|smart-|fast-|ai-|gpt-|llm-|next-|super-)")
_EXT_GROUPS = {
    ".py": "py",
    ".js": "js",
    ".ts": "js",
    ".jsx": "js",
    ".tsx": "js",
    ".json": "config",
    ".yaml": "config",
    ".yml": "config",
    ".toml": "config",
    ".ini": "config",
    ".env": "config",
    ".properties": "config",
    ".java": "java",
    ".go": "go",
    ".sh": "shell",
}
_SEV_TO_ORD = {"LOW": 1, "INFO": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_SEV_TO_CVSS = {"LOW": 3.0, "INFO": 2.0, "MEDIUM": 5.5, "HIGH": 7.5, "CRITICAL": 9.3}


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


class MLModelRegistry:
    def __init__(self, artifacts_dir: Path) -> None:
        self.artifacts_dir = artifacts_dir
        self.bundles: dict[str, dict[str, Any]] = {}

    def load_all(self) -> dict[str, bool]:
        status: dict[str, bool] = {}
        for name in ("cvefixes_triage", "creddata_secrets", "slopsquatting"):
            path = self.artifacts_dir / f"{name}_model.joblib"
            if path.exists():
                try:
                    self.bundles[name] = joblib.load(path)
                    status[name] = True
                    logger.info("Loaded ML bundle '%s' (%s)", name, self.bundles[name].get("model_name"))
                except Exception:
                    logger.exception("Failed to load ML bundle '%s'", name)
                    status[name] = False
            else:
                logger.warning("ML bundle missing: %s", path)
                status[name] = False
        return status

    @property
    def is_loaded(self) -> bool:
        return bool(self.bundles)

    def _predict_bundle(self, bundle_name: str, row: dict[str, Any]) -> tuple[float, str]:
        bundle = self.bundles[bundle_name]
        cols: list[str] = bundle["feature_columns"]
        cat_cols: set[str] = set(bundle.get("categorical_cols", []))
        iqr_bounds: dict[str, tuple[float, float]] = bundle.get("iqr_bounds", {})
        log1p_cols: set[str] = set(bundle.get("skewed_log1p_cols", []))

        prepared: dict[str, Any] = {}
        for col in cols:
            val = row.get(col)
            if col in cat_cols:
                prepared[col] = str(val or "unknown").strip().lower()
            else:
                try:
                    num = float(val) if val is not None else 0.0
                    if math.isnan(num) or math.isinf(num):
                        num = 0.0
                except (TypeError, ValueError):
                    num = 0.0
                if col in iqr_bounds:
                    low, high = iqr_bounds[col]
                    num = max(float(low), min(float(high), num))
                if col in log1p_cols:
                    num = float(np.log1p(max(0.0, num)))
                prepared[col] = num

        df = pd.DataFrame([prepared])
        prob = float(bundle["pipeline"].predict_proba(df)[0, 1])
        prob = max(0.0, min(1.0, prob))
        return round(prob, 4), f"{bundle_name}:{bundle.get('model_name', 'model')}"

    def score_finding(self, item: dict[str, Any], suppress_threshold: float = DEFAULT_SUPPRESS_THRESHOLD) -> dict[str, Any]:
        source = str(item.get("source", "SAST")).upper()
        snippet = str(item.get("redacted_snippet", "") or "")
        file_path = str(item.get("file_path", "") or "")
        severity = str(item.get("severity", "MEDIUM")).upper()
        cwe_id = str(item.get("cwe_id", "UNKNOWN") or "UNKNOWN").upper()
        ext = Path(file_path).suffix.lower()

        if source == "SECRET" and "creddata_secrets" in self.bundles:
            has_placeholder = int(bool(_PLACEHOLDER_RE.search(snippet) or _PLACEHOLDER_RE.search(file_path)))
            features = {
                "ext_group": _EXT_GROUPS.get(ext, "other"),
                "category": "secret_leak",
                "token_length": max(0, len(snippet.strip())),
                "value_start": 0,
                "line_number": int(item.get("line_number") or 1),
                "has_secret_var_name": int(bool(_SECRET_VAR_RE.search(snippet) or _SECRET_VAR_RE.search(str(item.get("title", ""))))),
                "has_placeholder_word": has_placeholder,
                "is_in_env_or_config": int(bool(_CONFIG_FILE_RE.search(file_path))),
                "is_in_test_path": int(bool(_TEST_FILE_RE.search(file_path))),
                "predefined_pattern": 1,
                "is_crypto_key_flag": int("private key" in snippet.lower()),
            }
            prob, model_used = self._predict_bundle("creddata_secrets", features)
            # Never auto-suppress a deterministic secret hit unless it is clearly a placeholder or in a test path
            is_low_risk_ctx = bool(has_placeholder or features["is_in_test_path"])
            suppress = (prob < suppress_threshold) and is_low_risk_ctx
            reason = (
                "Placeholder or test-path secret pattern lowered confidence."
                if is_low_risk_ctx
                else "Direct credential detector match retained (never auto-suppressed outside test/placeholder paths)."
            )
            return {
                "ml_true_positive_prob": prob,
                "is_suppressed_fp": suppress,
                "model_used": model_used,
                "triage_reason": reason,
            }

        if source == "SLOPSQUAT" and "slopsquatting" in self.bundles:
            pkg_name = str(item.get("package_name") or snippet.split("==")[0].strip()).lower()
            features = {
                "ecosystem": str(item.get("ecosystem", "pypi")).lower(),
                "package_age_days": float(item.get("package_age_days", 0.0)),
                "recent_downloads": float(item.get("recent_downloads", 0.0)),
                "min_levenshtein_to_top_pkg": float(item.get("min_levenshtein_to_top_pkg", 3.0)),
                "hyphen_count": pkg_name.count("-"),
                "underscore_count": pkg_name.count("_"),
                "digit_count": sum(ch.isdigit() for ch in pkg_name),
                "exists_on_registry": int(bool(item.get("exists_on_registry", False))),
                "has_ai_buzzword_prefix": int(bool(_BUZZWORD_RE.match(pkg_name))),
            }
            prob, model_used = self._predict_bundle("slopsquatting", features)
            reason = (
                "Package missing from registry — strong slopsquatting risk."
                if not features["exists_on_registry"]
                else "Package metadata scored by Slopsquatting detector."
            )
            return {
                "ml_true_positive_prob": prob,
                "is_suppressed_fp": prob < suppress_threshold,
                "model_used": model_used,
                "triage_reason": reason,
            }

        if "cvefixes_triage" in self.bundles:
            lines = snippet.splitlines() or [""]
            line_count = len(lines)
            comment_lines = sum(1 for ln in lines if ln.strip().startswith(("#", "//", "/*", "*")))
            lang = "python" if ext == ".py" else "javascript" if ext in {".js", ".jsx"} else "typescript" if ext in {".ts", ".tsx"} else "unknown"
            features = {
                "language": lang,
                "cwe_family": cwe_id if cwe_id.startswith("CWE-") else "OTHER",
                "is_test_file": int(bool(_TEST_FILE_RE.search(file_path))),
                "is_example_or_mock": int(bool(re.search(r"(?i)(example|sample|mock|demo)", file_path))),
                "is_config_file": int(bool(_CONFIG_FILE_RE.search(file_path))),
                "code_line_count": line_count,
                "cyclomatic_complexity_est": 1 + len(_COMPLEXITY_RE.findall(snippet)),
                "comment_ratio": comment_lines / max(1, line_count),
                "has_sanitization_call": int(bool(_SANITIZE_RE.search(snippet))),
                "has_auth_decorator": int(bool(_AUTH_DEC_RE.search(snippet))),
                "cvss_score": _SEV_TO_CVSS.get(severity, 5.5),
                "rule_severity_ordinal": _SEV_TO_ORD.get(severity, 2),
            }
            prob, model_used = self._predict_bundle("cvefixes_triage", features)
            # Deterministic URL header/CORS findings are direct protocol observations, so never suppress them via AST model.
            suppress = False if source == "URL" else (prob < suppress_threshold)
            reason = (
                "Direct live-URL configuration observation (not suppressed)."
                if source == "URL"
                else "Scored against CVEfixes vulnerability vs. patched patterns."
            )
            return {
                "ml_true_positive_prob": prob,
                "is_suppressed_fp": suppress,
                "model_used": model_used,
                "triage_reason": reason,
            }

        return {
            "ml_true_positive_prob": 0.5,
            "is_suppressed_fp": False,
            "model_used": "unavailable",
            "triage_reason": "No trained model artifact loaded; defaulted to unsuppressed.",
        }
