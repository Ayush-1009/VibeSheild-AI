"""LiteLLM Gateway with automatic 429 failover: Gemini -> Groq -> Ollama local."""

from __future__ import annotations

import logging
import os
from typing import Any, AsyncIterator

logger = logging.getLogger(__name__)


def build_model_chain() -> list[dict[str, Any]]:
    """Build ordered LLM failover chain strictly from configured environment variables."""
    chain: list[dict[str, Any]] = []

    primary_model = os.getenv("PRIMARY_MODEL", "gemini/gemini-2.5-flash").strip()
    gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
    if gemini_key:
        chain.append({"model": primary_model, "api_key": gemini_key})

    backup_model = os.getenv("BACKUP_MODEL", "groq/llama-3.3-70b-versatile").strip()
    groq_key = os.getenv("GROQ_API_KEY", "").strip()
    if groq_key:
        chain.append({"model": backup_model, "api_key": groq_key})

    ollama_model = os.getenv("OLLAMA_MODEL", "ollama/qwen2.5-coder:7b").strip()
    ollama_base = os.getenv("OLLAMA_BASE_URL", "").strip()
    if ollama_base and os.getenv("ENABLE_OLLAMA_FALLBACK", "0") == "1":
        chain.append({"model": ollama_model, "api_base": ollama_base})

    return chain


def get_gateway_status() -> dict[str, Any]:
    chain = build_model_chain()
    return {
        "configured_models": [c["model"] for c in chain],
        "has_live_llm": bool(chain),
    }


def complete_with_failover(
    messages: list[dict[str, str]],
    *,
    temperature: float = 0.2,
    max_tokens: int = 700,
) -> tuple[str | None, str]:
    """Try configured LLM providers in order; return (content, model_used_or_fallback)."""
    chain = build_model_chain()
    if not chain:
        return None, "deterministic_rag_fallback"

    import litellm

    for entry in chain:
        model_name = entry["model"]
        kwargs: dict[str, Any] = {
            "model": model_name,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "timeout": 25,
        }
        if "api_key" in entry:
            kwargs["api_key"] = entry["api_key"]
        if "api_base" in entry:
            kwargs["api_base"] = entry["api_base"]
        try:
            resp = litellm.completion(**kwargs)
            text = resp.choices[0].message.content
            if text:
                return str(text), model_name
        except Exception as exc:
            logger.warning("LLM provider %s failed (failing over): %s", model_name, exc)
            continue

    return None, "deterministic_rag_fallback"


async def stream_with_failover(
    messages: list[dict[str, str]],
    *,
    temperature: float = 0.2,
    max_tokens: int = 700,
) -> tuple[AsyncIterator[str] | None, str]:
    """Return an async token generator from the first healthy configured LLM provider."""
    chain = build_model_chain()
    if not chain:
        return None, "deterministic_rag_fallback"

    import litellm

    for entry in chain:
        model_name = entry["model"]
        kwargs: dict[str, Any] = {
            "model": model_name,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": True,
            "timeout": 30,
        }
        if "api_key" in entry:
            kwargs["api_key"] = entry["api_key"]
        if "api_base" in entry:
            kwargs["api_base"] = entry["api_base"]
        try:
            stream = await litellm.acompletion(**kwargs)

            async def _gen(s=stream):
                async for chunk in s:
                    delta = chunk.choices[0].delta.content if chunk.choices else None
                    if delta:
                        yield str(delta)

            return _gen(), model_name
        except Exception as exc:
            logger.warning("Streaming LLM provider %s failed (failing over): %s", model_name, exc)
            continue

    return None, "deterministic_rag_fallback"
