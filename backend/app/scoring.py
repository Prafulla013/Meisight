from app import rules
from app.schemas import Finding
from app.schemas import HardeningAssessment
from app.schemas import ScamAssessment

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def rank(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda item: (SEVERITY_ORDER.index(item.severity), -item.scam_weight))


def assess_scam(findings: list[Finding], official: bool) -> ScamAssessment:
    total = sum(finding.scam_weight for finding in findings)
    if official:
        total = total // 2
    score = min(total, 100)
    if score >= rules.HIGH_RISK_FLOOR:
        return ScamAssessment(score=score, verdict="High Risk")
    if score >= rules.MEDIUM_RISK_FLOOR:
        return ScamAssessment(score=score, verdict="Medium Risk")
    return ScamAssessment(score=score, verdict="Low Risk")


def assess_hardening(findings: list[Finding], reachable: bool) -> HardeningAssessment:
    if not reachable:
        return HardeningAssessment(score=None, grade=None)
    cookie_total = sum(item.hardening_penalty for item in findings if item.category == "cookies")
    other_total = sum(item.hardening_penalty for item in findings if item.category != "cookies")
    score = max(100 - other_total - min(cookie_total, rules.COOKIE_PENALTY_CAP), 0)
    grade = next(letter for floor, letter in rules.GRADE_FLOORS if score >= floor)
    return HardeningAssessment(score=score, grade=grade)


def explain(
    scam: ScamAssessment,
    hardening: HardeningAssessment,
    findings: list[Finding],
    brand: str | None,
    problem: str | None,
    status: int | None,
) -> tuple[str, list[str]]:
    if scam.verdict == "High Risk":
        opening = "This link looks dangerous. Do not enter passwords, pay, or open anything it offers."
    elif scam.verdict == "Medium Risk":
        opening = "This link shows warning signs. Confirm the address with the real organisation before trusting it."
    elif problem:
        opening = (
            "The address itself raised few warnings, but the page could not be inspected, "
            "so this is not a clean bill of health."
        )
    else:
        opening = "No strong scam signals were found. That lowers the concern but cannot prove a site is honest."

    sentences = [opening]
    if brand:
        sentences.append(f"The final domain is on the built-in list of official {brand} domains.")
    if problem:
        sentences.append(f"Meisight could not load the page: {problem}.")
    elif status and status >= 400:
        sentences.append(
            f"The server answered with status {status}, so these results describe an error or challenge page."
        )
    if hardening.grade:
        sentences.append(
            f"Separately, its browser-facing defences earn grade {hardening.grade}. "
            "This measures configuration quality, not honesty."
        )

    reasons = [finding.title for finding in rank(findings) if finding.scam_weight > 0][:6]
    if not reasons:
        reasons = ["None of the local lookalike, address, download or page-content rules added risk."]
    return " ".join(sentences), reasons
