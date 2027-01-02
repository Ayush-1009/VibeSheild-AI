import hmac
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, status

from app.services.llm_gateway import get_gateway_status
from app.services.ml_service import MLModelRegistry
from app.services.rag_service import OwaspRagService


def verify_internal_service_key(
    x_internal_service_key: str | None = Header(default=None),
) -> None:
    """Constant-time shared-key guard for Django -> FastAPI internal calls."""
    expected = os.getenv("INTERNAL_SERVICE_KEY", "")
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="INTERNAL_SERVICE_KEY is not configured.",
        )
    if not x_internal_service_key or not hmac.compare_digest(
        x_internal_service_key, expected
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid internal service key.",
        )


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Load ML artifacts and initialize RAG service on startup."""
    artifacts_dir = Path(os.getenv("ML_ARTIFACTS_DIR", "/ml/artifacts"))
    app.state.artifacts_dir = artifacts_dir
    registry = MLModelRegistry(artifacts_dir)
    app.state.model_load_status = registry.load_all()
    app.state.ml_registry = registry
    app.state.models_loaded = all(app.state.model_load_status.values())
    app.state.rag_service = OwaspRagService()
    yield


app = FastAPI(
    title="VibeShield AI — Inference & Remediation Service",
    version="0.5.0",
    lifespan=lifespan,
)

# Register routers after verify_internal_service_key is defined
from app.routers import chat, remediate, triage  # noqa: E402

app.include_router(triage.router)
app.include_router(remediate.router)
app.include_router(chat.router)


@app.get("/health")
async def health() -> dict[str, object]:
    """Liveness and capability summary for Docker healthchecks."""
    artifacts_dir: Path = app.state.artifacts_dir
    return {
        "status": "ok",
        "service": "vibeshield-ai-service",
        "models_loaded": bool(getattr(app.state, "models_loaded", False)),
        "model_status": getattr(app.state, "model_load_status", {}),
        "artifacts_dir_exists": artifacts_dir.exists(),
        "llm_gateway": get_gateway_status(),
    }
