"""POST /api/triage/batch — ML triage across CVEfixes, CredData, and Slopsquatting models."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field

from app.main import verify_internal_service_key
from app.services.redactor import redact_text

router = APIRouter(prefix="/api/triage", tags=["triage"])


class TriageFindingIn(BaseModel):
    id: str | int | None = None
    source: str = "SAST"
    title: str = ""
    severity: str = "MEDIUM"
    cwe_id: str = ""
    file_path: str = ""
    line_number: int | None = None
    redacted_snippet: str = ""
    package_name: str | None = None
    ecosystem: str = "pypi"
    exists_on_registry: bool = False
    package_age_days: float = 0.0
    recent_downloads: float = 0.0
    min_levenshtein_to_top_pkg: float = 3.0


class TriageBatchRequest(BaseModel):
    findings: list[TriageFindingIn] = Field(default_factory=list, max_length=250)
    suppress_threshold: float = Field(default=0.30, ge=0.0, le=1.0)


@router.post("/batch", dependencies=[Depends(verify_internal_service_key)])
async def triage_batch(payload: TriageBatchRequest, request: Request) -> dict:
    registry = request.app.state.ml_registry
    results = []
    for f in payload.findings:
        data = f.model_dump()
        data["redacted_snippet"] = redact_text(data.get("redacted_snippet", ""))
        data["title"] = redact_text(data.get("title", ""))
        scored = registry.score_finding(data, suppress_threshold=payload.suppress_threshold)
        results.append(
            {
                "id": f.id,
                **scored,
            }
        )
    suppressed = sum(1 for r in results if r["is_suppressed_fp"])
    return {
        "count": len(results),
        "suppressed_count": suppressed,
        "results": results,
    }
