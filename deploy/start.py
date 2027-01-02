"""Compose bootstrap for the AI service. Run before accepting requests."""
import hashlib
import os
import shutil
import tarfile
import tempfile
import time
from pathlib import Path
from urllib.request import urlopen

import psycopg


MODEL = "1110a243fdf4706b3f48f1d95db1a4f5529b4d41"
OWASP = "05bcb397a84bc97238ed43cd5b99969f09721fb8"
FILES = {
    "config.json": "953f9c0d463486b10a6871cc2fd59f223b2c70184f49815e7efbcab5d8908b41",
    "config_sentence_transformers.json": "061ca9d39661d6c6d6de5ba27f79a1cd5770ea247f8d46412a68a498dc5ac9f3",
    "modules.json": "84e40c8e006c9b1d6c122e02cba9b02458120b5fb0c87b746c41e0207cf642cf",
    "sentence_bert_config.json": "fc1993fde0a95c24ec6c022539d41cf6e2f7c9721e5415d6fb6897472a9cd4b7",
    "special_tokens_map.json": "303df45a03609e4ead04bc3dc1536d0ab19b5358db685b6f3da123d05ec200e3",
    "tokenizer.json": "be50c3628f2bf5bb5e3a7f17b1f74611b2561a3a27eeab05e5aa30f411572037",
    "tokenizer_config.json": "acb92769e8195aabd29b7b2137a9e6d6e25c476a4f15aa4355c233426c61576b",
    "vocab.txt": "07eced375cec144d27c900241f3e339478dec958f92fddbc551f295c992038a3",
    "model.safetensors": "53aa51172d142c89d9012cce15ae4d6cc0ca6895895114379cacb4fab128d9db",
    "1_Pooling/config.json": "4be450dde3b0273bb9787637cfbd28fe04a7ba6ab9d36ac48e92b11e350ffc23",
}


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def download(url, path, expected):
    if path.is_file() and digest(path) == expected:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".part")
    print("Fetching", path.name)
    for attempt in range(3):
        try:
            with urlopen(url, timeout=120) as source, partial.open("wb") as dest:
                shutil.copyfileobj(source, dest)
            if digest(partial) != expected:
                raise ValueError(f"Checksum mismatch for {path.name}")
            partial.replace(path)
            return
        except OSError:
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)
        finally:
            partial.unlink(missing_ok=True)


def seed():
    model_dir = Path(os.environ["EMBEDDING_MODEL_NAME"])
    for name, sha in FILES.items():
        download(f"https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/resolve/{MODEL}/{name}",
                 model_dir / name, sha)

    revision = f"{OWASP}:{MODEL}"
    with psycopg.connect(host=os.environ["POSTGRES_HOST"], user=os.getenv("POSTGRES_USER", "vibeshield"),
                         dbname=os.getenv("POSTGRES_DB", "vibeshield"),
                         password=os.environ["POSTGRES_PASSWORD"], autocommit=True) as db:
        db.execute("SELECT pg_advisory_lock(924601)")
        db.execute("CREATE TABLE IF NOT EXISTS vibeshield_seed (revision text PRIMARY KEY, chunks int NOT NULL)")
        if db.execute("SELECT to_regclass('owasp_knowledge_chunks')").fetchone()[0]:
            if db.execute("SELECT 1 FROM vibeshield_seed WHERE revision = %s AND chunks > 0 "
                          "AND chunks = (SELECT count(*) FROM owasp_knowledge_chunks)", (revision,)).fetchone():
                print("OWASP knowledge index ready")
                return
        archive = model_dir.parent / f"owasp-{OWASP}.tar.gz"
        download(f"https://codeload.github.com/OWASP/CheatSheetSeries/tar.gz/{OWASP}", archive,
                 "f714131a0c693b8d13e5face91840040c165052153b09721c4521c753bcbc723")
        with tempfile.TemporaryDirectory() as folder, tarfile.open(archive) as files:
            for member in files:
                path = Path(member.name)
                if member.isfile() and path.parent.name == "cheatsheets" and path.suffix == ".md":
                    (Path(folder) / path.name).write_bytes(files.extractfile(member).read())
            if not any(Path(folder).glob("*.md")):
                raise RuntimeError("No OWASP sheets found")
            os.environ["OWASP_DIR"] = folder
            import ingest_owasp_rag
            print("Indexing OWASP sheets on CPU. The first run may take several minutes.")
            if ingest_owasp_rag.main():
                raise RuntimeError("OWASP ingestion failed")
        db.execute("INSERT INTO vibeshield_seed SELECT %s, count(*) FROM owasp_knowledge_chunks "
                   "ON CONFLICT (revision) DO UPDATE SET chunks=excluded.chunks", (revision,))


if __name__ == "__main__":
    for key, path in [("POSTGRES_PASSWORD", "/run/postgres/password"), ("INTERNAL_SERVICE_KEY", "/run/internal/key")]:
        if not os.getenv(key):
            os.environ[key] = Path(path).read_text().strip()
    models = Path(os.environ["ML_ARTIFACTS_DIR"])
    expected = {"creddata_secrets_model.joblib", "cvefixes_triage_model.joblib", "slopsquatting_model.joblib"}
    for line in (models / "SHA256SUMS").read_text().splitlines():
        checksum, filename = line.split()
        expected.remove(filename)
        if digest(models / filename) != checksum:
            raise RuntimeError(f"Invalid ML artifact: {filename}")
    if expected:
        raise RuntimeError(f"Missing model checksums: {sorted(expected)}")
    seed()
    os.execvp("uvicorn", ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8001"])
