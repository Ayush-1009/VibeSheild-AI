"""Build real Slopsquatting dataset from 0pstech + Trend Micro + live PyPI/npm metadata.

Combines hallucinated AI-suggested packages (label=1) with legitimate popular
PyPI & npm packages (label=0), querying real public PyPI/npm JSON APIs to enrich
package existence, age in days, and recent downloads.
"""

from __future__ import annotations

import csv
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pandas as pd
from rapidfuzz.distance import Levenshtein

ML_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = ML_DIR / "data" / "raw"
OUT_CSV = RAW_DIR / "slopsquatting_raw.csv"

BUZZWORD_PREFIX_RE = re.compile(r"(?i)^(py-|auto-|easy-|smart-|fast-|ai-|gpt-|llm-|next-|super-)")

# Well-known legitimate top packages (reference corpus for Levenshtein + label=0)
TOP_PYPI = [
    "requests", "numpy", "pandas", "flask", "django", "fastapi", "uvicorn", "pydantic",
    "pytest", "scipy", "scikit-learn", "torch", "tensorflow", "matplotlib", "seaborn",
    "boto3", "botocore", "urllib3", "certifi", "charset-normalizer", "idna", "six",
    "setuptools", "wheel", "pip", "pyyaml", "cryptography", "cffi", "pillow", "jinja2",
    "markupsafe", "werkzeug", "click", "itsdangerous", "sqlalchemy", "psycopg2-binary",
    "redis", "celery", "httpx", "aiohttp", "beautifulsoup4", "lxml", "packaging",
    "typing-extensions", "python-dotenv", "python-dateutil", "pytz", "tzdata", "protobuf",
    "grpcio", "openai", "anthropic", "transformers", "huggingface-hub", "datasets",
    "xgboost", "lightgbm", "joblib", "tqdm", "rich", "typer", "starlette", "gunicorn",
    "black", "ruff", "mypy", "flake8", "isort", "coverage", "paramiko", "pyjwt",
    "passlib", "bcrypt", "networkx", "sympy", "plotly", "streamlit", "gradio", "langchain",
    "regex", "pyarrow", "duckdb", "polars", "shap", "optuna", "mlflow", "sentry-sdk",
    "stripe", "twilio", "sendgrid", "dnspython", "watchdog", "colorama", "tabulate",
    "loguru", "structlog", "tenacity", "marshmallow", "cerberus", "jsonschema", "pymongo",
    "motor", "alembic", "django-allauth", "djangorestframework", "whitenoise", "docker",
]

TOP_NPM = [
    "react", "react-dom", "next", "express", "lodash", "axios", "typescript", "tailwindcss",
    "vite", "webpack", "eslint", "prettier", "jest", "vitest", "mocha", "chai", "zod",
    "prisma", "mongoose", "sequelize", "pg", "mysql2", "redis", "ioredis", "dotenv",
    "cors", "helmet", "morgan", "jsonwebtoken", "bcryptjs", "passport", "socket.io",
    "ws", "graphql", "apollo-server", "trpc", "redux", "zustand", "tanstack", "framer-motion",
    "lucide-react", "chart.js", "recharts", "d3", "three", "date-fns", "dayjs", "moment",
    "uuid", "nanoid", "chalk", "commander", "yargs", "inquirer", "ora", "debug", "winston",
    "pino", "nodemon", "ts-node", "tsx", "esbuild", "rollup", "postcss", "autoprefixer",
    "sass", "styled-components", "emotion", "clsx", "classnames", "swr", "formik",
    "react-hook-form", "react-router-dom", "stripe", "nodemailer", "multer", "sharp",
    "puppeteer", "playwright", "cheerio", "jsdom", "marked", "dompurify", "highlight.js",
    "diff2html", "firebase", "supabase", "aws-sdk", "openai", "langchain", "ai",
    "body-parser", "cookie-parser", "express-rate-limit", "compression", "supertest",
    "cypress", "storybook", "husky", "lint-staged", "concurrently", "cross-env", "rimraf",
]


def _extract_hallucinated_packages(limit: int = 250) -> list[tuple[str, str]]:
    """Collect real (package_name, ecosystem) pairs from 0pstech & Trend Micro datasets."""
    found: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    # 1. Trend Micro slopsquatting.jsonl (exact real schema uses "modulenotfound")
    tm_jsonl = RAW_DIR / "slopsquatting_trendmicro" / "slopsquatting.jsonl"
    if tm_jsonl.exists():
        with tm_jsonl.open("r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                candidates = rec.get("modulenotfound") or []
                if not isinstance(candidates, list):
                    continue
                for item in candidates:
                    if not isinstance(item, str):
                        continue
                    cleaned = item.lower().split("==")[0].split(">=")[0].strip()
                    if not cleaned or len(cleaned) > 80 or " " in cleaned:
                        continue
                    key = (cleaned, "pypi")
                    if key not in seen:
                        seen.add(key)
                        found.append(key)
                        if len(found) >= limit // 2:
                            break
                if len(found) >= limit // 2:
                    break
        print(f"[info] Trend Micro extracted: {len(found)} unique hallucinated packages")

    # 2. 0pstech slopsquatting-dataset (exact real schema: slopsquatting.csv with ecosystem,name)
    op_csv = RAW_DIR / "slopsquatting_0pstech" / "slopsquatting.csv"
    before_op = len(found)
    if op_csv.exists() and len(found) < limit:
        eco_map = {"pypi": "pypi", "npm": "npm", "crates.io": "crates", "go": "go"}
        with op_csv.open("r", encoding="utf-8", errors="ignore", newline="") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                raw_eco = str(row.get("ecosystem", "")).strip().lower()
                eco = eco_map.get(raw_eco)
                if eco not in {"pypi", "npm"}:
                    continue
                cleaned = str(row.get("name", "")).strip().lower()
                if cleaned and 2 <= len(cleaned) <= 80 and " " not in cleaned:
                    key = (cleaned, eco)
                    if key not in seen:
                        seen.add(key)
                        found.append(key)
                        if len(found) >= limit:
                            break
        print(f"[info] 0pstech added: {len(found) - before_op} unique hallucinated packages")

    return found


def _query_pypi(client: httpx.Client, name: str) -> tuple[int, float, float]:
    """Return (exists, age_days, approx_recent_downloads) from real PyPI JSON API."""
    try:
        resp = client.get(f"https://pypi.org/pypi/{name}/json", timeout=6.0)
        if resp.status_code != 200:
            return 0, 0.0, 0.0
        data = resp.json()
        releases = data.get("releases") or {}
        upload_dates: list[datetime] = []
        for files in releases.values():
            for f in files or []:
                ts = f.get("upload_time_iso_8601") or f.get("upload_time")
                if ts:
                    try:
                        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
                        if dt.tzinfo is None:
                            dt = dt.replace(tzinfo=timezone.utc)
                        upload_dates.append(dt)
                    except ValueError:
                        pass
        age_days = 0.0
        if upload_dates:
            oldest = min(upload_dates)
            age_days = max(0.0, (datetime.now(timezone.utc) - oldest).days)
        # Fetch real weekly/monthly downloads from pypistats when available
        downloads = 0.0
        try:
            dl_resp = client.get(f"https://pypistats.org/api/packages/{name}/recent", timeout=4.0)
            if dl_resp.status_code == 200:
                downloads = float((dl_resp.json().get("data") or {}).get("last_month", 0))
        except Exception:
            downloads = 0.0
        return 1, age_days, downloads
    except Exception:
        return 0, 0.0, 0.0


def _query_npm(client: httpx.Client, name: str) -> tuple[int, float, float]:
    """Return (exists, age_days, last_month_downloads) from real npm Registry & API."""
    try:
        resp = client.get(f"https://registry.npmjs.org/{name}", timeout=6.0)
        if resp.status_code != 200:
            return 0, 0.0, 0.0
        data = resp.json()
        created_raw = (data.get("time") or {}).get("created")
        age_days = 0.0
        if created_raw:
            try:
                dt = datetime.fromisoformat(str(created_raw).replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                age_days = max(0.0, (datetime.now(timezone.utc) - dt).days)
            except ValueError:
                pass
        downloads = 0.0
        try:
            dl_resp = client.get(f"https://api.npmjs.org/downloads/point/last-month/{name}", timeout=4.0)
            if dl_resp.status_code == 200:
                downloads = float(dl_resp.json().get("downloads", 0))
        except Exception:
            downloads = 0.0
        return 1, age_days, downloads
    except Exception:
        return 0, 0.0, 0.0


def _min_levenshtein(name: str, eco: str) -> int:
    corpus = TOP_NPM if eco == "npm" else TOP_PYPI
    # Ignore exact self-match if package is in the top list itself
    dists = [Levenshtein.distance(name, ref) for ref in corpus if ref != name]
    return min(dists) if dists else 0


def build_feature_row(
    client: httpx.Client, name: str, eco: str, label: int
) -> dict[str, object]:
    if eco == "npm":
        exists, age_days, downloads = _query_npm(client, name)
    elif eco == "pypi":
        exists, age_days, downloads = _query_pypi(client, name)
    else:
        exists, age_days, downloads = 0, 0.0, 0.0

    return {
        "package_name": name,
        "ecosystem": eco,
        "label": label,
        "exists_on_registry": exists,
        "package_age_days": round(age_days, 1),
        "recent_downloads": round(downloads, 1),
        "min_levenshtein_to_top_pkg": _min_levenshtein(name, eco),
        "name_length": len(name),
        "hyphen_count": name.count("-"),
        "underscore_count": name.count("_"),
        "digit_count": sum(ch.isdigit() for ch in name),
        "has_ai_buzzword_prefix": int(bool(BUZZWORD_PREFIX_RE.match(name))),
    }


def main() -> int:
    hallucinated = _extract_hallucinated_packages(limit=120)
    if not hallucinated:
        print("[error] No hallucinated packages extracted from raw repos!")
        return 1

    # Balanced legitimate sample matching count across PyPI and npm
    legit_target = len(hallucinated)
    half = legit_target // 2
    legit_pairs: list[tuple[str, str]] = (
        [(p, "pypi") for p in TOP_PYPI[:half]]
        + [(p, "npm") for p in TOP_NPM[: legit_target - half]]
    )

    print(f"[info] Querying real registry metadata for {len(hallucinated)} hallucinated + {len(legit_pairs)} legitimate packages...")
    rows: list[dict[str, object]] = []
    with httpx.Client(headers={"User-Agent": "VibeShield-AI-ML/1.0"}) as client:
        for i, (name, eco) in enumerate(hallucinated, start=1):
            rows.append(build_feature_row(client, name, eco, label=1))
            if i % 30 == 0:
                print(f"  hallucinated progress: {i}/{len(hallucinated)}")
        for i, (name, eco) in enumerate(legit_pairs, start=1):
            rows.append(build_feature_row(client, name, eco, label=0))
            if i % 30 == 0:
                print(f"  legitimate progress:   {i}/{len(legit_pairs)}")

    df = pd.DataFrame(rows)
    OUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(OUT_CSV, index=False, encoding="utf-8")
    print(f"[done] Saved {len(df)} real slopsquatting rows -> {OUT_CSV}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
