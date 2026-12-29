"""Full Data Science Pipeline: EDA, Cleaning, Feature Engineering, Selection & Model Training.

Executes reproducible pipeline across all 3 VibeShield AI ML datasets:
  1. cvefixes_triage   (False-Positive Triage Classifier — CVEfixes)
  2. creddata_secrets  (Secret Leak Classifier — Samsung CredData)
  3. slopsquatting     (AI-Hallucinated Package Detector — 0pstech + Trend Micro + PyPI/npm)

Generates:
  - ml/reports/eda/<dataset>/*.png   (class dist, box plots, hist+KDE, Pearson/Spearman heatmaps, 2D regplots, before/after skew)
  - ml/data/processed/*_processed.csv
  - ml/artifacts/<dataset>_model.joblib
  - ml/reports/model_metrics.json
"""

from __future__ import annotations

import json
import math
import re
import sys
import warnings
from pathlib import Path

import joblib
import matplotlib
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from xgboost import XGBClassifier

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

warnings.filterwarnings("ignore")
sns.set_theme(style="darkgrid", palette="muted")

ML_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = ML_DIR / "data" / "raw"
PROCESSED_DIR = ML_DIR / "data" / "processed"
ARTIFACTS_DIR = ML_DIR / "artifacts"
EDA_ROOT = ML_DIR / "reports" / "eda"
METRICS_PATH = ML_DIR / "reports" / "model_metrics.json"

TEST_FILE_RE = re.compile(r"(?i)(test|spec|__tests__|mock|fixture)")
CONFIG_FILE_RE = re.compile(r"(?i)(config|settings|\.env|\.ini|\.ya?ml|\.json|\.toml)")
SANITIZE_RE = re.compile(
    r"(?i)(escape|sanitize|DOMPurify|bleach|parameteriz|prepare|validator|csrf|hmac|hashlib|bcrypt|argon2|encodeURIComponent)"
)
AUTH_DEC_RE = re.compile(
    r"(?i)(login_required|permission_required|IsAuthenticated|require_auth|verifyToken|jwt|auth_middleware|user=request\.user|owner=)"
)
COMPLEXITY_RE = re.compile(r"\b(if|elif|else|for|while|except|catch|case|&&|\|\||\?)\b")


def build_cvefixes_features() -> pd.DataFrame:
    """Transform real CVEfixes raw Parquet into paired TP (code_before=1) & FP (code_after=0) rows."""
    raw_path = RAW_DIR / "cvefixes_raw.parquet"
    if not raw_path.exists():
        raise FileNotFoundError(f"Missing {raw_path}; run download_datasets.py first.")
    df_raw = pd.read_parquet(raw_path)
    print(f"[cvefixes] Loaded raw shape: {df_raw.shape} | columns: {list(df_raw.columns)}")

    # Detect before/after code column names flexibly across HF revisions
    def _pick(cols: list[str]) -> str | None:
        lower_map = {c.lower(): c for c in df_raw.columns}
        for c in cols:
            if c in lower_map:
                return lower_map[c]
        return None

    col_before = _pick(["code_before", "before_change", "vulnerable_code", "func_before", "old_code", "code"])
    col_after = _pick(["code_after", "after_change", "fixed_code", "func_after", "new_code"])
    col_lang = _pick(["programming_language", "language", "lang"])
    col_cwe = _pick(["cwe_id", "cwe", "cwe_ids"])
    col_cvss = _pick(["cvss_score", "cvss3_base_score", "cvss2_base_score", "score"])
    col_file = _pick(["file_paths", "filename", "file_path", "filepath", "name"])

    def _row_feats(code: str, label: int, lang: str, cwe: str, cvss: float, fname: str) -> dict:
        code_s = str(code or "")
        lines = code_s.splitlines() or [""]
        line_count = len(lines)
        comment_lines = sum(
            1 for ln in lines if ln.strip().startswith(("#", "//", "/*", "*"))
        )
        cwe_clean = str(cwe or "UNKNOWN").split(",")[0].strip().upper()[:20]
        if cwe_clean in {"", "NONE", "NAN"}:
            cwe_clean = "UNKNOWN"
        lang_clean = str(lang or "unknown").strip().lower()
        if lang_clean in {"py", "python3"}:
            lang_clean = "python"
        elif lang_clean in {"js", "jsx"}:
            lang_clean = "javascript"
        elif lang_clean in {"ts", "tsx"}:
            lang_clean = "typescript"

        # Rule severity ordinal derived cleanly from CVSS score (1=Low, 2=Med, 3=High, 4=Crit)
        sev_ord = 4 if cvss >= 9.0 else 3 if cvss >= 7.0 else 2 if cvss >= 4.0 else 1
        return {
            "label": label,
            "language": lang_clean,
            "cwe_family": cwe_clean,
            "is_test_file": int(bool(TEST_FILE_RE.search(fname))),
            "is_example_or_mock": int(bool(re.search(r"(?i)(example|sample|mock|demo)", fname))),
            "is_config_file": int(bool(CONFIG_FILE_RE.search(fname))),
            "code_line_count": line_count,
            "char_length": len(code_s),
            "cyclomatic_complexity_est": 1 + len(COMPLEXITY_RE.findall(code_s)),
            "comment_ratio": round(comment_lines / max(1, line_count), 4),
            "has_sanitization_call": int(bool(SANITIZE_RE.search(code_s))),
            "has_auth_decorator": int(bool(AUTH_DEC_RE.search(code_s))),
            "rule_severity_ordinal": sev_ord,
            "cvss_score": float(cvss) if pd.notna(cvss) else 5.0,
        }

    records: list[dict] = []
    for _, r in df_raw.iterrows():
        lang = r[col_lang] if col_lang else "python"
        cwe = r[col_cwe] if col_cwe else "UNKNOWN"
        raw_cvss = r[col_cvss] if col_cvss else np.nan
        try:
            cvss = float(raw_cvss)
            if math.isnan(cvss):
                cvss = 5.0
        except (TypeError, ValueError):
            cvss = 5.0
        fname = str(r[col_file]) if col_file else ""

        if col_before and col_after:
            cb = str(r[col_before] or "")
            ca = str(r[col_after] or "")
            if cb.strip():
                records.append(_row_feats(cb, 1, lang, cwe, cvss, fname))
            if ca.strip() and ca != cb:
                records.append(_row_feats(ca, 0, lang, cwe, cvss, fname))
        elif col_before:
            # Single-column fallback using target label if present
            lbl_col = _pick(["target", "label", "is_vulnerable", "vul"])
            if lbl_col is not None:
                lbl = int(bool(r[lbl_col]))
                records.append(_row_feats(str(r[col_before] or ""), lbl, lang, cwe, cvss, fname))

    out = pd.DataFrame(records)
    # Keep top 8 CWE families so one-hot encoding stays compact
    top_cwes = set(out["cwe_family"].value_counts().head(8).index)
    out["cwe_family"] = out["cwe_family"].where(out["cwe_family"].isin(top_cwes), "OTHER")
    return out


def _save_eda_plots(
    df: pd.DataFrame,
    num_cols: list[str],
    target_col: str,
    out_dir: Path,
    stage: str,
) -> dict[str, float]:
    out_dir.mkdir(parents=True, exist_ok=True)
    skew_map: dict[str, float] = {}
    if not num_cols:
        return skew_map

    # 1. Class distribution (only once on 'before')
    if stage == "before":
        plt.figure(figsize=(6, 4))
        vc = df[target_col].value_counts().sort_index()
        sns.barplot(x=[str(k) for k in vc.index], y=vc.values, palette=["#10B981", "#EF4444"])
        plt.title(f"{out_dir.name} — Class Distribution (0=Negative, 1=Positive)")
        plt.xlabel("Target Class")
        plt.ylabel("Count")
        plt.tight_layout()
        plt.savefig(out_dir / "class_distribution.png", dpi=130)
        plt.close()

    # 2. Box plots for continuous numeric features
    cols_to_plot = num_cols[:9]
    n_cols = min(3, len(cols_to_plot))
    n_rows = math.ceil(len(cols_to_plot) / n_cols)
    fig, axes = plt.subplots(n_rows, n_cols, figsize=(4.5 * n_cols, 3.2 * n_rows))
    axes_arr = np.atleast_1d(axes).ravel()
    for ax, col in zip(axes_arr, cols_to_plot):
        sns.boxplot(x=df[col].dropna(), ax=ax, color="#6366F1")
        ax.set_title(f"{col} ({stage})")
    for ax in axes_arr[len(cols_to_plot) :]:
        ax.set_visible(False)
    plt.tight_layout()
    plt.savefig(out_dir / f"boxplots_{stage}.png", dpi=130)
    plt.close()

    # 3. Skewness histograms + KDE
    fig, axes = plt.subplots(n_rows, n_cols, figsize=(4.5 * n_cols, 3.2 * n_rows))
    axes_arr = np.atleast_1d(axes).ravel()
    for ax, col in zip(axes_arr, cols_to_plot):
        s = float(df[col].dropna().skew()) if df[col].dropna().nunique() > 1 else 0.0
        skew_map[col] = round(s, 3)
        sns.histplot(df[col].dropna(), kde=True, ax=ax, color="#38BDF8")
        ax.set_title(f"{col} (skew={s:.2f})")
    for ax in axes_arr[len(cols_to_plot) :]:
        ax.set_visible(False)
    plt.tight_layout()
    plt.savefig(out_dir / f"skewness_hist_kde_{stage}.png", dpi=130)
    plt.close()

    # 4. Pearson & Spearman correlation heatmaps + top correlated scatter pairs ('before' only)
    if stage == "before" and len(num_cols) >= 2:
        pearson = df[num_cols].corr(method="pearson").fillna(0)
        spearman = df[num_cols].corr(method="spearman").fillna(0)
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5.5))
        sns.heatmap(pearson, annot=True, fmt=".2f", cmap="coolwarm", vmin=-1, vmax=1, ax=ax1, cbar_kws={"shrink": 0.8})
        ax1.set_title(f"{out_dir.name} — Pearson Correlation")
        sns.heatmap(spearman, annot=True, fmt=".2f", cmap="coolwarm", vmin=-1, vmax=1, ax=ax2, cbar_kws={"shrink": 0.8})
        ax2.set_title(f"{out_dir.name} — Spearman Correlation")
        plt.tight_layout()
        plt.savefig(out_dir / "correlation_heatmaps.png", dpi=130)
        plt.close()

        # Find top 2 off-diagonal correlated pairs
        pairs = []
        for i, c1 in enumerate(num_cols):
            for j, c2 in enumerate(num_cols):
                if j <= i:
                    continue
                r = abs(float(pearson.loc[c1, c2]))
                pairs.append((r, c1, c2))
        pairs.sort(reverse=True)
        top_pairs = pairs[:2]
        if top_pairs:
            fig, axes = plt.subplots(1, len(top_pairs), figsize=(6 * len(top_pairs), 4.5))
            axes_arr = np.atleast_1d(axes).ravel()
            sample = df.sample(min(len(df), 1200), random_state=42)
            for ax, (r_val, c1, c2) in zip(axes_arr, top_pairs):
                sns.regplot(x=sample[c1], y=sample[c2], scatter_kws={"alpha": 0.35, "s": 14}, line_kws={"color": "#EF4444"}, ax=ax)
                ax.set_title(f"{c1} vs {c2} (|r|={r_val:.2f})")
            plt.tight_layout()
            plt.savefig(out_dir / "top_pairs_regplot.png", dpi=130)
            plt.close()

    # Fill skew for any columns beyond plot cap
    for col in num_cols:
        if col not in skew_map:
            skew_map[col] = round(float(df[col].dropna().skew()) if df[col].dropna().nunique() > 1 else 0.0, 3)
    return skew_map


def _run_dataset_pipeline(
    name: str,
    df_raw: pd.DataFrame,
    target_col: str,
    cat_cols: list[str],
    continuous_cols: list[str],
    binary_cols: list[str],
) -> dict:
    print(f"\n==================== {name.upper()} ====================")
    out_dir = EDA_ROOT / name
    mem_mb = df_raw.memory_usage(deep=True).sum() / (1024 * 1024)
    print(f"Raw shape: {df_raw.shape} | memory: {mem_mb:.2f} MB | duplicates: {df_raw.duplicated().sum()}")
    print(f"Missing %:\n{(df_raw.isna().mean() * 100).round(2).to_dict()}")
    print(f"Class balance:\n{df_raw[target_col].value_counts(normalize=True).round(4).to_dict()}")

    # Cleaning
    df = df_raw.drop_duplicates().dropna(subset=[target_col]).copy()
    for c in cat_cols:
        df[c] = df[c].fillna("unknown").astype(str).str.strip().str.lower()
    df[target_col] = df[target_col].astype(int)

    # Active continuous columns (drop zero-variance)
    cont_active = [c for c in continuous_cols if c in df.columns and df[c].nunique(dropna=True) > 1]
    bin_active = [c for c in binary_cols if c in df.columns and df[c].nunique(dropna=True) > 1]

    # Before EDA
    skew_before = _save_eda_plots(df, cont_active, target_col, out_dir, stage="before")

    # Split BEFORE fitting imputers / IQR bounds / log1p thresholds (prevents data leakage!)
    X_all = df[cont_active + bin_active + cat_cols].copy()
    y_all = df[target_col].values

    X_train, X_temp, y_train, y_temp = train_test_split(
        X_all, y_all, test_size=0.30, stratify=y_all, random_state=42
    )
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp, y_temp, test_size=0.50, stratify=y_temp, random_state=42
    )

    # Outlier IQR capping + log1p treatment (thresholds fit strictly on train split)
    skewed_cols_treated: list[str] = []
    iqr_bounds: dict[str, tuple[float, float]] = {}
    for col in cont_active:
        q1 = float(X_train[col].quantile(0.25))
        q3 = float(X_train[col].quantile(0.75))
        iqr = q3 - q1
        if iqr > 0:
            low, high = q1 - 1.5 * iqr, q3 + 1.5 * iqr
            iqr_bounds[col] = (low, high)
            for part in (X_train, X_val, X_test):
                part[col] = part[col].clip(lower=low, upper=high)
        if abs(skew_before.get(col, 0.0)) > 1.0 and X_train[col].min() >= 0:
            skewed_cols_treated.append(col)
            for part in (X_train, X_val, X_test):
                part[col] = np.log1p(part[col].clip(lower=0))

    # Recombine cleaned frame solely for post-treatment visualization & processed CSV export
    df_clean_vis = pd.concat([X_train, X_val, X_test], axis=0).copy()
    df_clean_vis[target_col] = np.concatenate([y_train, y_val, y_test])
    skew_after = _save_eda_plots(df_clean_vis, cont_active, target_col, out_dir, stage="after")

    print("Skewness Before -> After:")
    for col in cont_active:
        print(f"  {col:30s}: {skew_before.get(col, 0):+.3f} -> {skew_after.get(col, 0):+.3f}")

    # Prune redundant numeric features with |r| > 0.90 (measured on train split)
    dropped_corr: list[str] = []
    if len(cont_active) >= 2:
        corr_mat = X_train[cont_active].corr().abs().fillna(0)
        upper = corr_mat.where(np.triu(np.ones(corr_mat.shape), k=1).astype(bool))
        dropped_corr = [col for col in upper.columns if any(upper[col] > 0.90)]
        cont_selected = [c for c in cont_active if c not in dropped_corr]
    else:
        cont_selected = list(cont_active)

    print(f"Dropped high-collinearity features (|r|>0.90): {dropped_corr}")

    num_selected = cont_selected + bin_active
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    processed_path = PROCESSED_DIR / f"{name}_processed.csv"
    df_clean_vis.to_csv(processed_path, index=False, encoding="utf-8")

    # Preprocessing pipeline
    preprocessor = ColumnTransformer(
        transformers=[
            (
                "num",
                Pipeline([("imputer", SimpleImputer(strategy="median")), ("scaler", StandardScaler())]),
                num_selected,
            ),
            (
                "cat",
                Pipeline([
                    ("imputer", SimpleImputer(strategy="most_frequent")),
                    ("onehot", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
                ]),
                cat_cols,
            ),
        ]
    )

    pos_count = int((y_train == 1).sum())
    neg_count = int((y_train == 0).sum())
    spw = float(neg_count / max(1, pos_count))

    candidates = {
        "logistic_regression": LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42),
        "random_forest": RandomForestClassifier(
            n_estimators=200, max_depth=12, class_weight="balanced", random_state=42, n_jobs=-1
        ),
        "xgboost": XGBClassifier(
            n_estimators=250,
            max_depth=5,
            learning_rate=0.06,
            subsample=0.85,
            colsample_bytree=0.85,
            scale_pos_weight=spw,
            eval_metric="logloss",
            random_state=42,
            n_jobs=-1,
        ),
    }

    comparison: dict[str, dict] = {}
    best_name = ""
    best_f1 = -1.0
    best_pipe: Pipeline | None = None

    for model_name, clf in candidates.items():
        pipe = Pipeline([("prep", preprocessor), ("clf", clf)])
        pipe.fit(X_train[num_selected + cat_cols], y_train)
        val_probs = pipe.predict_proba(X_val[num_selected + cat_cols])[:, 1]
        val_preds = (val_probs >= 0.5).astype(int)
        val_f1 = float(f1_score(y_val, val_preds, zero_division=0))
        comparison[model_name] = {
            "val_f1": round(val_f1, 4),
            "val_pr_auc": round(float(average_precision_score(y_val, val_probs)), 4),
            "val_roc_auc": round(float(roc_auc_score(y_val, val_probs)), 4) if len(np.unique(y_val)) > 1 else 0.0,
        }
        if val_f1 > best_f1:
            best_f1 = val_f1
            best_name = model_name
            best_pipe = pipe

    assert best_pipe is not None
    # Final unbiased evaluation on held-out TEST split (15%)
    test_probs = best_pipe.predict_proba(X_test[num_selected + cat_cols])[:, 1]
    test_preds = (test_probs >= 0.5).astype(int)
    cm = confusion_matrix(y_test, test_preds, labels=[0, 1])
    tn, fp, fn, tp = int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1])
    fp_reduction_pct = round((tn / max(1, tn + fp)) * 100.0, 2)

    test_metrics = {
        "accuracy": round(float(accuracy_score(y_test, test_preds)), 4),
        "precision": round(float(precision_score(y_test, test_preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, test_preds, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, test_preds, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, test_probs)), 4) if len(np.unique(y_test)) > 1 else 0.0,
        "pr_auc": round(float(average_precision_score(y_test, test_probs)), 4),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "false_positive_reduction_pct": fp_reduction_pct,
    }

    # Permutation importance (fast, model-agnostic)
    perm = permutation_importance(
        best_pipe,
        X_test[num_selected + cat_cols],
        y_test,
        n_repeats=5,
        random_state=42,
        scoring="f1",
    )
    top_features = sorted(
        [
            {"feature": col, "importance": round(float(imp), 4)}
            for col, imp in zip(num_selected + cat_cols, perm.importances_mean)
        ],
        key=lambda x: x["importance"],
        reverse=True,
    )[:8]

    # Save winning pipeline + metadata bundle for FastAPI inference
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    artifact_path = ARTIFACTS_DIR / f"{name}_model.joblib"
    joblib.dump(
        {
            "pipeline": best_pipe,
            "model_name": best_name,
            "feature_columns": num_selected + cat_cols,
            "skewed_log1p_cols": skewed_cols_treated,
            "iqr_bounds": iqr_bounds,
            "categorical_cols": cat_cols,
        },
        artifact_path,
    )
    print(f"[saved] {artifact_path} | winner={best_name} | test_f1={test_metrics['f1_score']} | fp_reduction={fp_reduction_pct}%")

    return {
        "rows_raw": int(len(df_raw)),
        "rows_cleaned": int(len(df)),
        "split_sizes": {"train": int(len(X_train)), "val": int(len(X_val)), "test": int(len(X_test))},
        "class_balance_pos_pct": round(float(y_all.mean() * 100.0), 2),
        "skew_before": skew_before,
        "skew_after": skew_after,
        "log1p_treated_cols": skewed_cols_treated,
        "dropped_collinear_cols": dropped_corr,
        "validation_comparison": comparison,
        "winning_model": best_name,
        "test_metrics": test_metrics,
        "top_features_permutation": top_features,
        "artifact_path": str(artifact_path.relative_to(ML_DIR)),
    }


def main() -> int:
    all_metrics: dict[str, dict] = {}

    # 1. CVEfixes False-Positive Triage Model
    cve_df = build_cvefixes_features()
    all_metrics["cvefixes_triage"] = _run_dataset_pipeline(
        name="cvefixes_triage",
        df_raw=cve_df,
        target_col="label",
        cat_cols=["language", "cwe_family"],
        continuous_cols=["code_line_count", "char_length", "cyclomatic_complexity_est", "comment_ratio", "cvss_score", "rule_severity_ordinal"],
        binary_cols=["is_test_file", "is_example_or_mock", "is_config_file", "has_sanitization_call", "has_auth_decorator"],
    )

    # 2. Samsung CredData Secret Leak Classifier
    cred_path = PROCESSED_DIR / "creddata_lines.parquet"
    if not cred_path.exists():
        raise FileNotFoundError(f"Missing {cred_path}; run extract_creddata.py inside Linux Docker first.")
    cred_df = pd.read_parquet(cred_path)
    all_metrics["creddata_secrets"] = _run_dataset_pipeline(
        name="creddata_secrets",
        df_raw=cred_df,
        target_col="label",
        cat_cols=["ext_group", "category"],
        continuous_cols=[
            "token_length", "shannon_entropy", "uppercase_ratio", "lowercase_ratio",
            "digit_ratio", "special_char_ratio", "value_start", "line_number",
        ],
        binary_cols=[
            "has_secret_var_name", "has_placeholder_word", "is_in_env_or_config",
            "is_in_test_path", "predefined_pattern", "is_crypto_key_flag",
        ],
    )

    # 3. Slopsquatting Detector (0pstech + Trend Micro + live PyPI/npm metadata)
    slop_path = RAW_DIR / "slopsquatting_raw.csv"
    if not slop_path.exists():
        raise FileNotFoundError(f"Missing {slop_path}; run build_slopsquatting_dataset.py first.")
    slop_df = pd.read_csv(slop_path)
    all_metrics["slopsquatting"] = _run_dataset_pipeline(
        name="slopsquatting",
        df_raw=slop_df,
        target_col="label",
        cat_cols=["ecosystem"],
        continuous_cols=[
            "package_age_days", "recent_downloads", "min_levenshtein_to_top_pkg",
            "name_length", "hyphen_count", "underscore_count", "digit_count",
        ],
        binary_cols=["exists_on_registry", "has_ai_buzzword_prefix"],
    )

    METRICS_PATH.parent.mkdir(parents=True, exist_ok=True)
    METRICS_PATH.write_text(json.dumps(all_metrics, indent=2), encoding="utf-8")
    print(f"\n[complete] Saved real model metrics -> {METRICS_PATH}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
