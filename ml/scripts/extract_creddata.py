"""Extract & mask Samsung/CredData strictly inside a Linux Docker container.

Never run this on Windows NTFS because CredData contains filenames like
`version->1.2.js` that NTFS forbids. All feature metrics are computed in Linux
and raw candidate credential strings are masked before writing Parquet.

Usage (inside Linux container with /out mounted to ml/data/processed):
    python3 extract_creddata.py
"""

from __future__ import annotations

import csv
import math
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

WORK_DIR = Path("/tmp/creddata_work")
REPO_DIR = WORK_DIR / "CredData"
OUT_PATH = Path("/out/creddata_lines.parquet")

SECRET_VAR_RE = re.compile(
    r"(?i)\b(api[_-]?key|secret|token|password|passwd|pwd|auth|private[_-]?key|credential|access[_-]?key)\b"
)
PLACEHOLDER_RE = re.compile(
    r"(?i)(example|dummy|changeme|placeholder|your[_-]?|sample|fake|mock|test|xxxx|0000|1234|todo|replace)"
)
TEST_PATH_RE = re.compile(r"(?i)(/test/|/tests/|/spec/|__tests__|_test\.|\.test\.|mock|fixture)")
ENV_CONFIG_RE = re.compile(r"(?i)(\.env|config|settings|secret|\.ini|\.ya?ml|\.toml|\.properties)")
EXT_GROUPS = {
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
    ".rb": "other",
    ".php": "other",
    ".xml": "config",
    ".sh": "shell",
}


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def extract_token_value(line: str, value_start: int | None = None, value_end: int | None = None) -> str:
    if value_start is not None and value_end is not None and 0 <= value_start < value_end <= len(line):
        return line[value_start:value_end]
    # Fallback: extract quoted string or RHS after '=' / ':'
    m = re.search(r"""['"]([^'"]{4,200})['"]""", line)
    if m:
        return m.group(1)
    if "=" in line:
        return line.split("=", 1)[1].strip().strip("'\"")[:200]
    if ":" in line:
        return line.split(":", 1)[1].strip().strip("'\"")[:200]
    return line.strip()[:200]


def mask_value(value: str) -> str:
    if not value:
        return ""
    if len(value) <= 4:
        return "****"
    return f"{value[:2]}****{value[-2:]}"


def clone_creddata() -> None:
    if REPO_DIR.exists():
        return
    REPO_DIR.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "clone", "--depth", "1", "https://github.com/Samsung/CredData.git", str(REPO_DIR)],
        check=True,
    )
    # Download raw repo snapshots if CredData ships download_data.py
    dl = REPO_DIR / "download_data.py"
    if dl.exists():
        print("[info] Found download_data.py — skipping full gigabyte clone if meta CSV already works; checking meta/")


def main() -> int:
    import pandas as pd

    clone_creddata()
    meta_dir = REPO_DIR / "meta"
    if not meta_dir.exists():
        print(f"[error] meta directory not found in {REPO_DIR}")
        return 1

    meta_files = sorted(meta_dir.glob("*.csv"))
    print(f"[info] Found {len(meta_files)} CredData meta CSV files.")

    # Inspect schema from first file
    rows: list[dict] = []
    label_counts: Counter = Counter()
    max_rows = 25000

    for mf in meta_files:
        try:
            with mf.open("r", encoding="utf-8", errors="ignore", newline="") as fh:
                reader = csv.DictReader(fh)
                for rec in reader:
                    gt = str(rec.get("GroundTruth", "")).strip().upper()
                    if gt not in {"T", "F", "X"}:
                        continue
                    label = 1 if gt == "T" else 0
                    file_path = str(rec.get("FilePath", "")).strip()
                    category = str(rec.get("Category", "")).strip()
                    try:
                        line_start = int(rec.get("LineStart", -1))
                    except ValueError:
                        line_start = -1
                    try:
                        val_start = int(rec.get("ValueStart", -1))
                    except ValueError:
                        val_start = -1
                    try:
                        val_end = int(rec.get("ValueEnd", -1))
                    except ValueError:
                        val_end = -1
                    try:
                        predef = int(rec.get("PredefinedPattern", 0))
                    except ValueError:
                        predef = 0
                    cryptography = str(rec.get("CryptographyKey", "")).strip()
                    ext = Path(file_path).suffix.lower()

                    # Try reading real line if repo data is already present locally
                    actual_line = ""
                    candidate_path = REPO_DIR / file_path.lstrip("/")
                    if candidate_path.is_file() and line_start > 0:
                        try:
                            with candidate_path.open("r", encoding="utf-8", errors="ignore") as cf:
                                for idx, ln in enumerate(cf, start=1):
                                    if idx == line_start:
                                        actual_line = ln.rstrip("\n")
                                        break
                        except OSError:
                            actual_line = ""

                    # Derive token string (fallback to masked metadata only if raw snapshot not downloaded)
                    if actual_line:
                        tok = extract_token_value(
                            actual_line,
                            val_start if val_start >= 0 else None,
                            val_end if val_end >= 0 else None,
                        )
                        tok_len = len(tok)
                        ent = round(shannon_entropy(tok), 4)
                        upper_r = round(sum(c.isupper() for c in tok) / max(1, tok_len), 4)
                        lower_r = round(sum(c.islower() for c in tok) / max(1, tok_len), 4)
                        digit_r = round(sum(c.isdigit() for c in tok) / max(1, tok_len), 4)
                        special_r = round(sum(not c.isalnum() for c in tok) / max(1, tok_len), 4)
                        has_var = int(bool(SECRET_VAR_RE.search(actual_line)))
                        has_ph = int(bool(PLACEHOLDER_RE.search(actual_line)))
                        masked_tok = mask_value(tok)
                    else:
                        tok_len = max(0, (val_end - val_start) if (val_end > val_start >= 0) else 0)
                        ent = 0.0
                        upper_r = 0.0
                        lower_r = 0.0
                        digit_r = 0.0
                        special_r = 0.0
                        has_var = int(bool(SECRET_VAR_RE.search(category)))
                        has_ph = int(bool(PLACEHOLDER_RE.search(file_path)))
                        masked_tok = ""

                    rows.append(
                        {
                            "label": label,
                            "ground_truth_raw": gt,
                            "category": category.lower() or "unknown",
                            "ext_group": EXT_GROUPS.get(ext, "other"),
                            "file_ext": ext or "none",
                            "token_length": tok_len,
                            "shannon_entropy": ent,
                            "uppercase_ratio": upper_r,
                            "lowercase_ratio": lower_r,
                            "digit_ratio": digit_r,
                            "special_char_ratio": special_r,
                            "has_secret_var_name": has_var,
                            "has_placeholder_word": has_ph,
                            "is_in_env_or_config": int(bool(ENV_CONFIG_RE.search(file_path))),
                            "is_in_test_path": int(bool(TEST_PATH_RE.search(file_path))),
                            "predefined_pattern": predef,
                            "is_crypto_key_flag": int(bool(cryptography)),
                            "value_start": max(0, val_start),
                            "line_number": max(0, line_start),
                            "has_raw_line": int(bool(actual_line)),
                            "masked_sample": masked_tok,
                        }
                    )
                    label_counts[label] += 1
                    if len(rows) >= max_rows:
                        break
        except Exception as exc:
            print(f"[warn] Skipped {mf.name}: {exc}")
        if len(rows) >= max_rows:
            break

    if not rows:
        print("[error] Extracted 0 CredData rows!")
        return 1

    df = pd.DataFrame(rows)
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(OUT_PATH, index=False)
    print(
        f"[done] Saved {len(df)} masked CredData rows -> {OUT_PATH} "
        f"| label_counts={dict(label_counts)} | with_raw_line={int(df['has_raw_line'].sum())}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
