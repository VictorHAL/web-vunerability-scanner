from schemas import CheckResult, CheckStatus, RiskLevel


SECURITY_HEADERS = [
    {
        "header": "content-security-policy",
        "item": "Fontes de conteúdo permitidas (CSP)",
        "descricao": "Define de onde o site pode carregar scripts e arquivos. Sem essa regra, códigos maliciosos podem ser executados com mais facilidade.",
        "risco": RiskLevel.ALTO,
        "recomendacao": "Configure o header Content-Security-Policy para aceitar conteúdo apenas de fontes confiáveis. Exemplo inicial: Content-Security-Policy: default-src 'self'",
    },
    {
        "header": "strict-transport-security",
        "item": "Uso obrigatório de conexão segura (HSTS)",
        "descricao": "Orienta o navegador a acessar o site sempre com HTTPS. Isso evita que uma conexão segura seja trocada por uma conexão desprotegida.",
        "risco": RiskLevel.ALTO,
        "recomendacao": "Após confirmar que todo o site funciona com HTTPS, adicione: Strict-Transport-Security: max-age=31536000; includeSubDomains",
    },
    {
        "header": "x-frame-options",
        "item": "Proteção contra site incorporado (X-Frame-Options)",
        "descricao": "Impede que outras páginas exibam seu site dentro delas para induzir o usuário a clicar em botões sem perceber.",
        "risco": RiskLevel.MEDIO,
        "recomendacao": "Se o site não precisa aparecer dentro de outras páginas, adicione: X-Frame-Options: DENY. Se precisa aparecer apenas dentro do próprio domínio, use SAMEORIGIN.",
    },
    {
        "header": "x-content-type-options",
        "item": "Tipo de arquivo protegido (X-Content-Type-Options)",
        "descricao": "Impede que o navegador tente adivinhar o formato de um arquivo e execute algo diferente do esperado.",
        "risco": RiskLevel.MEDIO,
        "recomendacao": "Adicione o header X-Content-Type-Options: nosniff para o navegador respeitar o tipo declarado de cada arquivo.",
    },
    {
        "header": "referrer-policy",
        "item": "Privacidade ao abrir outros links (Referrer-Policy)",
        "descricao": "Controla quanto do endereço da página atual é compartilhado quando o usuário acessa outro link.",
        "risco": RiskLevel.BAIXO,
        "recomendacao": "Adicione Referrer-Policy: strict-origin-when-cross-origin para compartilhar somente o necessário com outros sites. Para mais privacidade, use no-referrer.",
    },
    {
        "header": "permissions-policy",
        "item": "Permissões do navegador (Permissions-Policy)",
        "descricao": "Limita o uso de recursos sensíveis, como câmera, microfone e localização, quando eles não são necessários.",
        "risco": RiskLevel.BAIXO,
        "recomendacao": "Bloqueie os recursos que o site não utiliza. Exemplo: Permissions-Policy: geolocation=(), microphone=(), camera=()",
    },
]

EXPOSED_HEADERS = [
    {
        "header": "server",
        "item": "Informação do servidor exposta",
        "descricao": "O site informa qual servidor utiliza. Esse detalhe pode ajudar alguém a procurar falhas específicas dessa tecnologia.",
        "risco": RiskLevel.BAIXO,
        "recomendacao": "Remova ou reduza os detalhes enviados pelo header Server nas configurações do servidor web.",
    },
    {
        "header": "x-powered-by",
        "item": "Tecnologia da aplicação exposta",
        "descricao": "O site revela a tecnologia utilizada. Essa informação pode facilitar a busca por falhas conhecidas.",
        "risco": RiskLevel.BAIXO,
        "recomendacao": "Remova o header X-Powered-By. Em aplicações Express.js, por exemplo, use: app.disable('x-powered-by')",
    },
]


def check_security_headers(headers: dict) -> list[CheckResult]:
    results = []
    headers_lower = {k.lower(): v for k, v in headers.items()}

    for check in SECURITY_HEADERS:
        presente = check["header"] in headers_lower
        results.append(CheckResult(
            item=check["item"],
            descricao=check["descricao"],
            status=CheckStatus.OK if presente else CheckStatus.FALHOU,
            risco=None if presente else check["risco"],
            recomendacao=None if presente else check["recomendacao"],
        ))

    for check in EXPOSED_HEADERS:
        exposto = check["header"] in headers_lower
        results.append(CheckResult(
            item=check["item"],
            descricao=check["descricao"],
            status=CheckStatus.FALHOU if exposto else CheckStatus.OK,
            risco=check["risco"] if exposto else None,
            recomendacao=check["recomendacao"] if exposto else None,
        ))

    return results
