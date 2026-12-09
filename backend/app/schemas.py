from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel
from pydantic import ConfigDict
from pydantic import Field
from pydantic import StrictBool
from pydantic import field_validator

Severity = Literal["critical", "high", "medium", "low", "info"]

Category = Literal["transport", "headers", "cookies", "cors", "disclosure", "address", "download", "content", "domain"]


class AuditRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=3, max_length=2048)
    allow_local: StrictBool = False

    @field_validator("url")
    @classmethod
    def normalize_url(cls, value: str) -> str:
        url = value.strip()
        if any(character.isspace() or not character.isprintable() for character in url):
            raise ValueError("The URL must not contain spaces or control characters")
        if "\\" in url:
            raise ValueError("The URL must not contain backslashes")
        if "://" not in url:
            url = f"https://{url}"
        parts = urlsplit(url)
        if parts.scheme.lower() not in {"http", "https"}:
            raise ValueError("Only http and https URLs can be audited")
        if not parts.hostname:
            raise ValueError("The URL needs a hostname")
        if parts.port == 0:
            raise ValueError("Port 0 is not valid")
        return url


class Snippet(BaseModel):
    server: str
    code: str


class Finding(BaseModel):
    id: str
    category: Category
    severity: Severity
    title: str
    detail: str
    evidence: str
    owasp: str
    cwe: str
    scam_weight: int = 0
    hardening_penalty: int = 0
    fixes: list[Snippet] = Field(default_factory=list)
    prevention: list[str] = Field(default_factory=list)


class Hop(BaseModel):
    url: str
    status: int | None = None
    location: str | None = None
    address: str | None = None
    elapsed_ms: int | None = None
    note: str | None = None


class Certificate(BaseModel):
    protocol: str | None = None
    cipher: str | None = None
    subject: str | None = None
    issuer: str | None = None
    san: list[str] = Field(default_factory=list)
    expires_on: str | None = None
    days_remaining: int | None = None
    trusted: bool = False
    error: str | None = None


class DomainProfile(BaseModel):
    registrable: str
    official_brand: str | None = None
    registered_on: str | None = None
    age_days: int | None = None
    registrar: str | None = None
    registry_status: str = "skipped"
    dns_status: str = "skipped"
    name_servers: list[str] = Field(default_factory=list)
    mail_servers: list[str] = Field(default_factory=list)
    has_spf: bool | None = None
    has_caa: bool | None = None


class ScamAssessment(BaseModel):
    score: int
    verdict: Literal["Low Risk", "Medium Risk", "High Risk"]


class HardeningAssessment(BaseModel):
    score: int | None
    grade: str | None


class AuditReport(BaseModel):
    requested_url: str
    final_url: str
    scanned_at: str
    duration_ms: int
    reachable: bool
    status_code: int | None
    scam: ScamAssessment
    hardening: HardeningAssessment
    summary: str
    reasons: list[str]
    prevention: list[str]
    hops: list[Hop]
    certificate: Certificate | None
    domain: DomainProfile
    findings: list[Finding]
