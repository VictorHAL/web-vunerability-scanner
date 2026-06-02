from schemas import CheckResult, CheckStatus, RiskLevel

# Peso de cada nível de risco na penalização do score
RISK_PENALTY = {
    RiskLevel.ALTO: 15,
    RiskLevel.MEDIO: 8,
    RiskLevel.BAIXO: 3,
}


def _get_penalty_key(check: CheckResult) -> str:
    if check.item.startswith("Cookie "):
        for protection in ("HttpOnly", "Secure", "SameSite"):
            if f"({protection})" in check.item:
                return f"cookie:{protection}"
    return check.item


def calculate_score(checks: list[CheckResult]) -> int:
    score = 100
    penalized_checks = set()
    for check in checks:
        if check.status == CheckStatus.FALHOU and check.risco:
            penalty_key = _get_penalty_key(check)
            if penalty_key in penalized_checks:
                continue
            penalized_checks.add(penalty_key)
            score -= RISK_PENALTY.get(check.risco, 0)
    return max(0, score)
