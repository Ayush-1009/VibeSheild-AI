"""Download real datasets for VibeShield AI Phase 4 into ml/data/raw/.

Datasets downloaded here (Windows & Linux safe):
  1. CVEfixes (Hugging Face Parquet: hitoshura25/cvefixes)
  2. 0pstech Slopsquatting Dataset (GitHub shallow clone)
  3. Trend Micro Slopsquatting Dataset (GitHub shallow clone)
  4. OWASP Cheat Sheet Series (GitHub shallow clone)

Samsung/CredData MUST be extracted inside a Linux Docker container using
`ml/scripts/extract_creddata.py` so NTFS filename limits never fail.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

# Hugging Face uses copies instead of symlinks on Windows without Developer Mode;
# silence the harmless symlink warning cleanly.
os.environ.setdefault("HF_HUB_DISABLE_SYMLINKS_WARNING", "1")

ML_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = ML_DIR / "data" / "raw"
PROCESSED_DIR = ML_DIR / "data" / "processed"


def _clone_if_missing(url: str, dest: Path) -> None:
    if dest.exists() and any(dest.iterdir()):
        print(f"[skip] Already present: {dest}")
        return
    print(f"[clone] {url} -> {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "clone", "--depth", "1", url, str(dest)],
        check=True,
    )


def download_cvefixes_sample(max_rows: int = 4000) -> None:
    """Stream/load hitoshura25/cvefixes from Hugging Face into a clean local Parquet file."""
    out_path = RAW_DIR / "cvefixes_raw.parquet"
    if out_path.exists() and out_path.stat().st_size > 10_000:
        print(f"[skip] Already present: {out_path} ({out_path.stat().st_size:,} bytes)")
        return

    print("[download] Streaming hitoshura25/cvefixes from Hugging Face...")
    import pandas as pd
    from datasets import load_dataset

    # Stream to avoid downloading multi-GB unused splits while gathering real Python/JS/TS rows.
    ds = load_dataset("hitoshura25/cvefixes", split="train", streaming=True)
    rows: list[dict] = []
    wanted_langs = {"python", "javascript", "typescript", "jsx", "tsx", "py", "js", "ts"}
    seen = 0
    for row in ds:
        seen += 1
        if seen == 1:
            print(f"[info] CVEfixes columns: {list(row.keys())}")
        # Check common language column names across dataset revisions
        lang = str(
            row.get("programming_language")
            or row.get("language")
            or row.get("lang")
            or ""
        ).strip().lower()
        if lang and lang not in wanted_langs:
            if seen > 60_000 and len(rows) >= 500:
                break
            continue
        rows.append(dict(row))
        if len(rows) >= max_rows:
            break

    if not rows:
        print("[warn] Language filter returned 0 rows; falling back to first rows without filter.")
        ds2 = load_dataset("hitoshura25/cvefixes", split="train", streaming=True)
        for i, row in enumerate(ds2):
            rows.append(dict(row))
            if i + 1 >= max_rows:
                break

    df = pd.DataFrame(rows)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(out_path, index=False)
    print(f"[done] Saved {len(df)} real CVEfixes rows -> {out_path}")


def main() -> int:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)

    _clone_if_missing(
        "https://github.com/0pstech/slopsquatting-dataset.git",
        RAW_DIR / "slopsquatting_0pstech",
    )
    _clone_if_missing(
        "https://github.com/trendmicro/slopsquatting.git",
        RAW_DIR / "slopsquatting_trendmicro",
    )
    _clone_if_missing(
        "https://github.com/OWASP/CheatSheetSeries.git",
        RAW_DIR / "owasp_cheatsheets",
    )
    download_cvefixes_sample(max_rows=3000)

    print("[complete] All Windows-safe raw datasets downloaded.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
