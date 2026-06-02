# 🔍 Web Vulnerability Scanner

Scanner de vulnerabilidades na camada de aplicação web.

**Disciplina:** Segurança Cibernética — UNIFOR  
**Integrantes:** Victor Hansi, Gil Melo, Marcos Antonio Félix  
**Framework:** CyBOK — Web & Mobile Security

---

## 🚀 Como rodar

### Com Docker (recomendado)

```bash
docker-compose up --build
```

- API: `http://localhost:8000`
- Documentação interativa: `http://localhost:8000/docs`
- Interface web: `http://localhost:3000`

---

### Sem Docker

```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --reload
```

---

## 🖥️ Como rodar o frontend

### Opção recomendada: Docker

O frontend utiliza Nginx e encaminha automaticamente as requisições da interface para a API.

1. Instale e abra o [Docker Desktop](https://www.docker.com/products/docker-desktop/).
2. Na pasta raiz do projeto, execute:

```bash
docker compose up --build
```

3. Aguarde a inicialização dos serviços `frontend` e `backend`.
4. Acesse a interface em: `http://localhost:3000`
5. Informe uma URL pública, como `https://example.com`, e clique em **Analisar agora**.

Para encerrar os serviços:

```bash
docker compose down
```

### Sem Docker

O frontend é estático e pode ser servido com o Python:

```bash
python -m http.server 3000 --directory frontend
```

Depois, acesse: `http://localhost:3000`

> Para executar análises sem Docker, também é necessário iniciar o backend separadamente e configurar um proxy local para `/api`.

---

## 📡 Uso da API

### Escanear uma URL

**POST** `/api/v1/scan`

```json
{
  "url": "https://exemplo.com.br"
}
```

**Resposta:**

```json
{
  "url": "https://exemplo.com.br",
  "score": 65,
  "total_checks": 10,
  "passou": 5,
  "falhou": 5,
  "checks": [
    {
      "item": "Protocolo HTTPS",
      "descricao": "A aplicação utiliza HTTPS...",
      "status": "OK",
      "risco": null,
      "recomendacao": null
    },
    {
      "item": "Content-Security-Policy (CSP)",
      "descricao": "Previne ataques XSS...",
      "status": "FALHOU",
      "risco": "ALTO",
      "recomendacao": "Adicione o header Content-Security-Policy..."
    }
  ]
}
```

---

## ✅ Verificações realizadas

| Verificação | Risco se ausente |
|---|---|
| Protocolo HTTPS | ALTO |
| Content-Security-Policy | ALTO |
| Strict-Transport-Security (HSTS) | ALTO |
| X-Frame-Options | MÉDIO |
| X-Content-Type-Options | MÉDIO |
| Referrer-Policy | BAIXO |
| Permissions-Policy | BAIXO |
| Server header exposto | BAIXO |
| X-Powered-By exposto | BAIXO |
| Cookies: HttpOnly | ALTO |
| Cookies: Secure | ALTO |
| Cookies: SameSite | MÉDIO |

---

## 🏗️ Estrutura do projeto

```
web-vulnerability-scanner/
├── backend/
│   ├── main.py              # Entry point FastAPI
│   ├── schemas.py           # Modelos Pydantic
│   ├── routers/
│   │   └── scanner.py       # Endpoint POST /scan
│   ├── scanner/
│   │   ├── headers.py       # Verificação de headers HTTP
│   │   ├── cookies.py       # Verificação de cookies
│   │   ├── https_check.py   # Verificação de HTTPS
│   │   └── score.py         # Cálculo do score de segurança
│   ├── tests/
│   │   └── test_scanner.py  # Testes automatizados
│   ├── requirements.txt
│   └── Dockerfile
├── frontend/
│   ├── index.html           # Interface principal
│   ├── styles.css           # Estilos e responsividade
│   ├── app.js               # Integração com a API
│   ├── nginx.conf           # Proxy reverso para o backend
│   └── Dockerfile
├── docker-compose.yml
└── README.md
```

---

## 🛡️ Segurança da própria ferramenta

- **Prevenção de SSRF:** URLs internas (localhost, 192.168.x.x) são bloqueadas
- **Timeout:** Requisições limitadas a 10 segundos
- **CORS:** Configurável para restringir origens em produção
