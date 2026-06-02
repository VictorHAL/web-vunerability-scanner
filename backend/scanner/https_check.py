from schemas import CheckResult, CheckStatus, RiskLevel


def check_https(url: str) -> CheckResult:
    if url.startswith("https://"):
        return CheckResult(
            item="Conexão protegida por HTTPS",
            descricao="Os dados enviados entre o navegador e o site são criptografados durante a transmissão.",
            status=CheckStatus.OK,
            risco=None,
            recomendacao=None,
        )
    return CheckResult(
        item="Conexão protegida por HTTPS",
        descricao="O site usa HTTP sem criptografia. Informações enviadas pelo usuário podem trafegar de forma desprotegida.",
        status=CheckStatus.FALHOU,
        risco=RiskLevel.ALTO,
        recomendacao="Instale um certificado SSL/TLS, ative HTTPS no servidor e redirecione todos os acessos HTTP para HTTPS.",
    )
