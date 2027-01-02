"""OWASP Cheat Sheet RAG retrieval over PostgreSQL 16 pgvector (HNSW cosine)."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


class OwaspRagService:
    def __init__(self) -> None:
        self.model_name = os.getenv("EMBEDDING_MODEL_NAME", "all-MiniLM-L6-v2")
        self._embedder = None

    def _get_embedder(self):
        if self._embedder is None:
            from sentence_transformers import SentenceTransformer

            self._embedder = SentenceTransformer(self.model_name, trust_remote_code=False)
        return self._embedder

    def _connect(self):
        import psycopg
        from pgvector.psycopg import register_vector

        password = os.getenv("POSTGRES_PASSWORD")
        password_file = Path("/run/postgres/password")
        if not password and password_file.is_file():
            password = password_file.read_text().strip()
        conn = psycopg.connect(
            host=os.getenv("POSTGRES_HOST", "db"),
            port=int(os.getenv("POSTGRES_PORT", "5432")),
            dbname=os.getenv("POSTGRES_DB", "vibeshield"),
            user=os.getenv("POSTGRES_USER", "vibeshield"),
            password=password,
            connect_timeout=5,
        )
        register_vector(conn)
        return conn

    def search(self, query: str, top_k: int = 3) -> list[dict[str, Any]]:
        """Return top-k OWASP Cheat Sheet chunks ordered by cosine similarity."""
        cleaned = (query or "").strip()
        if not cleaned:
            return []
        try:
            embedder = self._get_embedder()
            q_emb = embedder.encode([cleaned], normalize_embeddings=True)[0].tolist()
            with self._connect() as conn:
                rows = conn.execute(
                    """
                    SELECT source_file, heading, content,
                           1 - (embedding <=> %s::vector) AS cosine_sim
                    FROM owasp_knowledge_chunks
                    ORDER BY embedding <=> %s::vector
                    LIMIT %s;
                    """,
                    (q_emb, q_emb, max(1, min(10, top_k))),
                ).fetchall()
            return [
                {
                    "source_file": r[0],
                    "heading": r[1],
                    "content": r[2][:700],
                    "cosine_sim": round(float(r[3]), 4),
                }
                for r in rows
            ]
        except Exception as exc:
            logger.warning("RAG pgvector search unavailable: %s", exc)
            return []
