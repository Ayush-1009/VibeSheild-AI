"""Ingest OWASP Cheat Sheet Series Markdown into PostgreSQL pgvector (HNSW index).

Designed to run inside the `ai_service` container where `sentence-transformers`,
`psycopg`, and `pgvector` are pre-installed.

Chunks by Markdown headings into 500-800 char windows with 100 char overlap,
embeds locally with CPU `all-MiniLM-L6-v2` (384-dim), upserts into
`owasp_knowledge_chunks`, and verifies with a real cosine-similarity query.
"""

from __future__ import annotations

import hashlib
import os
import re
import sys
from pathlib import Path

import psycopg
from pgvector.psycopg import register_vector
from sentence_transformers import SentenceTransformer

CHEATSHEETS_DIR = Path(os.getenv("OWASP_DIR", "/owasp_cheatsheets"))
MODEL_NAME = os.getenv("EMBEDDING_MODEL_NAME", "all-MiniLM-L6-v2")
CHUNK_TARGET_MIN = 500
CHUNK_MAX = 800
CHUNK_OVERLAP = 100


def _chunk_markdown(text: str, source_file: str) -> list[dict]:
    """Split Markdown by headings into overlapping 500-800 char chunks."""
    sections = re.split(r"(?m)^(?=#{1,3}\s+)", text)
    chunks: list[dict] = []

    for sec in sections:
        sec = sec.strip()
        if not sec:
            continue
        lines = sec.splitlines()
        heading = lines[0].lstrip("#").strip()[:200] if lines[0].startswith("#") else source_file
        body = "\n".join(lines).strip()
        if len(body) < 80:
            continue

        if len(body) <= CHUNK_MAX:
            chunk_id = hashlib.sha256(f"{source_file}:{heading}:{body[:120]}".encode()).hexdigest()[:32]
            chunks.append(
                {
                    "chunk_id": chunk_id,
                    "source_file": source_file,
                    "heading": heading,
                    "content": body,
                }
            )
            continue

        start = 0
        part = 0
        while start < len(body):
            end = min(len(body), start + CHUNK_MAX)
            # Snap to whitespace/newline near the end when possible
            if end < len(body):
                snap = body.rfind("\n", start + CHUNK_TARGET_MIN, end)
                if snap == -1:
                    snap = body.rfind(" ", start + CHUNK_TARGET_MIN, end)
                if snap != -1:
                    end = snap
            piece = body[start:end].strip()
            if len(piece) >= 80:
                chunk_id = hashlib.sha256(f"{source_file}:{heading}:{part}:{piece[:80]}".encode()).hexdigest()[:32]
                chunks.append(
                    {
                        "chunk_id": chunk_id,
                        "source_file": source_file,
                        "heading": heading,
                        "content": piece,
                    }
                )
            if end >= len(body):
                break
            start = max(end - CHUNK_OVERLAP, start + 1)
            part += 1

    return chunks


def _get_conn() -> psycopg.Connection:
    return psycopg.connect(
        host=os.getenv("POSTGRES_HOST", "db"),
        port=int(os.getenv("POSTGRES_PORT", "5432")),
        dbname=os.getenv("POSTGRES_DB", "vibeshield"),
        user=os.getenv("POSTGRES_USER", "vibeshield"),
        password=os.getenv("POSTGRES_PASSWORD", ""),
    )


def main() -> int:
    if not CHEATSHEETS_DIR.exists():
        print(f"[error] OWASP cheatsheets dir not found: {CHEATSHEETS_DIR}")
        return 1

    md_files = sorted(CHEATSHEETS_DIR.glob("*.md"))
    print(f"[info] Found {len(md_files)} OWASP Cheat Sheet Markdown files.")
    all_chunks: list[dict] = []
    for mf in md_files:
        text = mf.read_text(encoding="utf-8", errors="ignore")
        all_chunks.extend(_chunk_markdown(text, mf.name))

    # Deduplicate by chunk_id
    unique_chunks = list({c["chunk_id"]: c for c in all_chunks}.values())
    print(f"[info] Produced {len(unique_chunks)} chunks. Loading {MODEL_NAME}...")

    model = SentenceTransformer(MODEL_NAME, trust_remote_code=False)
    texts = [f"{c['heading']}\n{c['content']}" for c in unique_chunks]
    embeddings = model.encode(texts, batch_size=64, normalize_embeddings=True, show_progress_bar=False)

    with _get_conn() as conn:
        conn.execute("CREATE EXTENSION IF NOT EXISTS vector;")
        register_vector(conn)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS owasp_knowledge_chunks (
                chunk_id VARCHAR(64) PRIMARY KEY,
                source_file VARCHAR(255) NOT NULL,
                heading VARCHAR(255) NOT NULL,
                content TEXT NOT NULL,
                embedding vector(384) NOT NULL
            );
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_owasp_chunks_hnsw
            ON owasp_knowledge_chunks
            USING hnsw (embedding vector_cosine_ops);
            """
        )

        with conn.cursor() as cur:
            rows = [
                (c["chunk_id"], c["source_file"], c["heading"], c["content"], emb.tolist())
                for c, emb in zip(unique_chunks, embeddings)
            ]
            cur.executemany(
                """
                INSERT INTO owasp_knowledge_chunks (chunk_id, source_file, heading, content, embedding)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (chunk_id) DO UPDATE SET
                    heading = EXCLUDED.heading,
                    content = EXCLUDED.content,
                    embedding = EXCLUDED.embedding;
                """,
                rows,
            )
        conn.commit()

        # Real similarity query verification
        test_q = "How do I prevent SQL injection and broken access control IDOR?"
        q_emb = model.encode([test_q], normalize_embeddings=True)[0].tolist()
        hits = conn.execute(
            """
            SELECT source_file, heading, 1 - (embedding <=> %s::vector) AS cosine_sim
            FROM owasp_knowledge_chunks
            ORDER BY embedding <=> %s::vector
            LIMIT 3;
            """,
            (q_emb, q_emb),
        ).fetchall()
        print(f"[verify] Top-3 pgvector RAG matches for '{test_q}':")
        for sf, hd, sim in hits:
            print(f"  - {sf} | {hd} (cosine={sim:.4f})")

    print(f"[done] Upserted {len(unique_chunks)} OWASP RAG chunks into pgvector.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
