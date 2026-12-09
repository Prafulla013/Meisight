from fastapi import Depends
from fastapi import FastAPI
from fastapi import HTTPException
from fastapi import Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware

from app.audit import run_audit
from app.schemas import AuditReport
from app.schemas import AuditRequest
from app.targets import BlockedTarget

app = FastAPI(title="Meisight", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])


def require_json(request: Request) -> None:
    content_type = request.headers.get("content-type", "")
    if content_type.split(";")[0].strip().lower() != "application/json":
        raise HTTPException(status_code=415, detail="Send the request as application/json")


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/api/audit", response_model=AuditReport, dependencies=[Depends(require_json)])
async def audit(request: AuditRequest) -> AuditReport:
    try:
        return await run_audit(request)
    except BlockedTarget as error:
        raise HTTPException(
            status_code=403, detail=f"{error}. Turn on local targets only for systems you own."
        ) from error
