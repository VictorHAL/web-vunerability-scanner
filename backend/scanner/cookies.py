from schemas import CheckResult, CheckStatus, RiskLevel


def _parse_set_cookie_headers(headers) -> list[dict]:
    """Extrai e parseia todos os headers Set-Cookie da resposta."""
    cookies = []
    for header_name, header_value in headers.multi_items():
        if header_name.lower() == "set-cookie":
            parts = [p.strip() for p in header_value.split(";")]
            name = parts[0].split("=")[0].strip() if parts else "unknown"
            attrs = [p.lower() for p in parts[1:]]
            cookies.append({
                "name": name,
                "raw": header_value,
                "http_only": "httponly" in attrs,
                "secure": "secure" in attrs,
                "samesite": any(a.startswith("samesite") for a in attrs),
            })
    return cookies


def check_cookies(headers) -> list[CheckResult]:
    results = []
    cookies = _parse_set_cookie_headers(headers)

    if not cookies:
        results.append(CheckResult(
            item="Cookies",
            descricao="Nenhum cookie foi identificado na resposta.",
            status=CheckStatus.OK,
            risco=None,
            recomendacao=None,
        ))
        return results

    for cookie in cookies:
        name = cookie["name"]

        if not cookie["http_only"]:
            results.append(CheckResult(
                item=f"Cookie '{name}' — HttpOnly ausente",
                descricao=f"O cookie '{name}' pode ser acessado via JavaScript, vulnerável a XSS.",
                status=CheckStatus.FALHOU,
                risco=RiskLevel.ALTO,
                recomendacao=f"Adicione a flag HttpOnly: Set-Cookie: {name}=valor; HttpOnly",
            ))

        if not cookie["secure"]:
            results.append(CheckResult(
                item=f"Cookie '{name}' — Secure ausente",
                descricao=f"O cookie '{name}' pode ser transmitido via HTTP sem criptografia.",
                status=CheckStatus.FALHOU,
                risco=RiskLevel.ALTO,
                recomendacao=f"Adicione a flag Secure: Set-Cookie: {name}=valor; Secure",
            ))

        if not cookie["samesite"]:
            results.append(CheckResult(
                item=f"Cookie '{name}' — SameSite ausente",
                descricao=f"O cookie '{name}' está vulnerável a ataques CSRF.",
                status=CheckStatus.FALHOU,
                risco=RiskLevel.MEDIO,
                recomendacao=f"Adicione SameSite: Set-Cookie: {name}=valor; SameSite=Strict",
            ))

        if cookie["http_only"] and cookie["secure"] and cookie["samesite"]:
            results.append(CheckResult(
                item=f"Cookie '{name}'",
                descricao=f"O cookie '{name}' está configurado corretamente com HttpOnly, Secure e SameSite.",
                status=CheckStatus.OK,
                risco=None,
                recomendacao=None,
            ))

    return results