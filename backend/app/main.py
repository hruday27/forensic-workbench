from typing import Literal

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy.exc import OperationalError

from .auth import admin_router, auth_router
from .audit_api import router as audit_router
from .cases import router as case_router
from .dashboard import router as dashboard_router
from .evidence import router as evidence_router
from .evidence_assignments import router as assignments_router
from .graph import router as graph_router
from .investigation_search import router as search_router
from .original_access import router as original_access_router
from .reports import router as reports_router


class HealthResponse(BaseModel):
    status: Literal["ok"] = "ok"
    service: Literal["forensic-workbench"] = "forensic-workbench"


app = FastAPI(title="Privacy-Preserving Digital Forensics Using Advanced Cryptographic Techniques", version="0.1.0")
app.include_router(auth_router)
app.include_router(admin_router)
app.include_router(case_router)
app.include_router(dashboard_router)
app.include_router(evidence_router)
app.include_router(assignments_router)
app.include_router(graph_router)
app.include_router(search_router)
app.include_router(original_access_router)
app.include_router(audit_router)
app.include_router(reports_router)


@app.exception_handler(OperationalError)
def database_unavailable(_request: Request, _error: OperationalError) -> JSONResponse:
    return JSONResponse(status_code=503, content={"detail": "The database is temporarily unavailable."})


@app.exception_handler(RequestValidationError)
def invalid_request(_request: Request, error: RequestValidationError) -> JSONResponse:
    details = [{key: item[key] for key in ("type", "loc", "msg")} for item in error.errors()]
    return JSONResponse(status_code=422, content={"detail": details})


@app.get("/api/health", response_model=HealthResponse, tags=["System"])
def health(response: Response) -> HealthResponse:
    """Confirm that the API process can answer requests."""
    response.headers["Cache-Control"] = "no-store"
    return HealthResponse()

