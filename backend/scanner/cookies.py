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
            descricao="O site não enviou cookies nesta resposta. Não há configurações de cookies para revisar neste acesso.",
            status=CheckStatus.OK,
            risco=None,
            recomendacao=None,
        ))
        return results

    for cookie in cookies:
        name = cookie["name"]

        if not cookie["http_only"]:
            results.append(CheckResult(
                item=f"Cookie '{name}' acessível por scripts (HttpOnly)",
                descricao=f"O cookie '{name}' pode ser lido por códigos executados na página. Se houver um script malicioso, informações do usuário podem ficar expostas.",
                status=CheckStatus.FALHOU,
                risco=RiskLevel.ALTO,
                recomendacao=f"Adicione a flag HttpOnly para impedir a leitura do cookie por scripts: Set-Cookie: {name}=valor; HttpOnly",
            ))

        if not cookie["secure"]:
            results.append(CheckResult(
                item=f"Cookie '{name}' enviado sem proteção (Secure)",
                descricao=f"O cookie '{name}' também pode ser enviado por uma conexão HTTP sem criptografia.",
                status=CheckStatus.FALHOU,
                risco=RiskLevel.ALTO,
                recomendacao=f"Adicione a flag Secure para enviar o cookie somente por HTTPS: Set-Cookie: {name}=valor; Secure",
            ))

        if not cookie["samesite"]:
            results.append(CheckResult(
                item=f"Cookie '{name}' aceito por outros sites (SameSite)",
                descricao=f"O cookie '{name}' não limita solicitações iniciadas por outros sites. Isso pode permitir ações indesejadas em nome do usuário.",
                status=CheckStatus.FALHOU,
                risco=RiskLevel.MEDIO,
                recomendacao=f"Adicione SameSite para limitar solicitações externas: Set-Cookie: {name}=valor; SameSite=Strict",
            ))

        if cookie["http_only"] and cookie["secure"] and cookie["samesite"]:
            results.append(CheckResult(
                item=f"Cookie '{name}'",
                descricao=f"O cookie '{name}' possui as proteções recomendadas: acesso restrito a scripts, envio por HTTPS e limite para solicitações externas.",
                status=CheckStatus.OK,
                risco=None,
                recomendacao=None,
            ))

    return results
