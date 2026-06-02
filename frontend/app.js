const API_URL = "/api/v1/scan";

const form = document.querySelector("#scan-form");
const input = document.querySelector("#url-input");
const scanButton = document.querySelector("#scan-button");
const scanProgress = document.querySelector("#scan-progress");
const progressBar = document.querySelector("#progress-bar");
const progressValue = document.querySelector("#progress-value");
const progressLabel = document.querySelector("#progress-label");
const errorCard = document.querySelector("#error-card");
const errorMessage = document.querySelector("#error-message");
const results = document.querySelector("#results");
const checksList = document.querySelector("#checks-list");
const checkTemplate = document.querySelector("#check-template");

const progressSteps = [
  [18, "Validando o domínio informado..."],
  [36, "Estabelecendo conexão com o servidor..."],
  [58, "Inspecionando headers de segurança..."],
  [76, "Verificando configurações de cookies..."],
  [91, "Calculando score e prioridades..."],
];

let progressTimer;

function normalizeUrl(value) {
  const url = value.trim();
  if (!url) return "";
  return /^https?:\/\//i.test(url) ? url : `https://${url}`;
}

function setLoading(isLoading) {
  scanButton.classList.toggle("loading", isLoading);
  scanButton.disabled = isLoading;
  input.disabled = isLoading;
  scanButton.querySelector(".button-label").textContent = isLoading
    ? "Analisando"
    : "Analisar agora";
}

function startProgress() {
  let index = 0;
  clearInterval(progressTimer);
  scanProgress.classList.add("visible");
  updateProgress(8, "Iniciando conexão segura...");

  progressTimer = setInterval(() => {
    if (index >= progressSteps.length) {
      clearInterval(progressTimer);
      return;
    }
    updateProgress(...progressSteps[index]);
    index += 1;
  }, 520);
}

function updateProgress(value, label) {
  progressBar.style.width = `${value}%`;
  progressValue.textContent = `${value}%`;
  progressLabel.textContent = label;
}

function stopProgress() {
  clearInterval(progressTimer);
  updateProgress(100, "Relatório concluído.");
  setTimeout(() => scanProgress.classList.remove("visible"), 350);
}

function showError(message) {
  errorMessage.textContent = message;
  errorCard.classList.add("visible");
}

function clearError() {
  errorCard.classList.remove("visible");
}

function getScoreProfile(score) {
  if (score >= 85) {
    return {
      label: "Proteção consistente",
      title: "Boa postura de segurança",
      description: "A aplicação adota a maior parte das medidas esperadas. Revise os pontos restantes para elevar a proteção.",
      color: "#5ef0ad",
    };
  }
  if (score >= 60) {
    return {
      label: "Atenção recomendada",
      title: "Segurança intermediária",
      description: "A base está presente, mas algumas configurações importantes ainda precisam ser ajustadas.",
      color: "#ffb45e",
    };
  }
  return {
    label: "Ação necessária",
    title: "Exposição relevante detectada",
    description: "Existem falhas que merecem prioridade. Comece pelos riscos altos destacados no diagnóstico.",
    color: "#ff7d75",
  };
}

function animateNumber(element, target) {
  const start = performance.now();
  const duration = 700;

  function tick(now) {
    const progress = Math.min((now - start) / duration, 1);
    element.textContent = Math.round(target * (1 - Math.pow(1 - progress, 3)));
    if (progress < 1) requestAnimationFrame(tick);
  }

  requestAnimationFrame(tick);
}

function getRiskProfile(check) {
  if (check.status === "OK") return ["SEGURO", "safe"];
  const profiles = {
    ALTO: ["ALTO", "high"],
    MEDIO: ["MÉDIO", "medium"],
    BAIXO: ["BAIXO", "low"],
  };
  return profiles[check.risco] || ["AVISO", "low"];
}

function renderCheck(check) {
  const fragment = checkTemplate.content.cloneNode(true);
  const card = fragment.querySelector(".check-card");
  const summary = fragment.querySelector(".check-summary");
  const statusIcon = fragment.querySelector(".check-status-icon");
  const recommendation = fragment.querySelector(".check-recommendation");
  const recommendationText = recommendation.querySelector("p");
  const isOk = check.status === "OK";
  const [riskText, riskClass] = getRiskProfile(check);

  statusIcon.classList.add(isOk ? "ok" : "failed");
  statusIcon.textContent = isOk ? "✓" : "!";
  fragment.querySelector(".check-name").textContent = check.item;
  fragment.querySelector(".check-description").textContent = check.descricao;
  fragment.querySelector(".risk-badge").textContent = riskText;
  fragment.querySelector(".risk-badge").classList.add(riskClass);

  if (check.recomendacao) {
    recommendationText.textContent = check.recomendacao;
    summary.addEventListener("click", () => {
      const isOpen = card.classList.toggle("open");
      summary.setAttribute("aria-expanded", String(isOpen));
    });
  } else {
    recommendation.remove();
    summary.querySelector(".chevron").remove();
    summary.style.cursor = "default";
  }

  return fragment;
}

function renderResults(data) {
  const scoreProfile = getScoreProfile(data.score);
  const scoreRing = document.querySelector("#score-ring");
  const scannedUrl = document.querySelector("#scanned-url");
  const failedChecks = data.checks.filter((check) => check.status !== "OK");
  const risks = failedChecks.reduce(
    (total, check) => {
      if (check.risco === "ALTO") total.high += 1;
      if (check.risco === "MEDIO") total.medium += 1;
      if (check.risco === "BAIXO") total.low += 1;
      return total;
    },
    { high: 0, medium: 0, low: 0 },
  );
  const passedPercentage = data.total_checks
    ? Math.round((data.passou / data.total_checks) * 100)
    : 0;

  scannedUrl.href = data.url;
  document.querySelector("#scanned-url-text").textContent = data.url;
  document.querySelector("#score-label").textContent = scoreProfile.label;
  document.querySelector("#score-label").style.color = scoreProfile.color;
  document.querySelector("#score-title").textContent = scoreProfile.title;
  document.querySelector("#score-description").textContent = scoreProfile.description;
  document.querySelector("#check-total").textContent = `${data.total_checks} verificações`;
  document.querySelector("#passed-total").textContent = `/ ${data.total_checks}`;
  document.querySelector("#passed-detail").textContent =
    `${passedPercentage}% das verificações passaram`;
  document.querySelector("#passed-progress").style.width = `${passedPercentage}%`;
  renderRiskSummary(risks);

  scoreRing.classList.toggle("critical-zero", data.score === 0);
  scoreRing.style.background =
    data.score === 0
      ? ""
      : `conic-gradient(${scoreProfile.color} ${data.score * 3.6}deg, rgba(174, 215, 204, 0.1) 0deg)`;
  checksList.replaceChildren(...data.checks.map(renderCheck));
  results.classList.add("visible");

  animateNumber(document.querySelector("#score-number"), data.score);
  animateNumber(document.querySelector("#passed-count"), data.passou);
  animateNumber(document.querySelector("#failed-count"), data.falhou);
  setTimeout(() => results.scrollIntoView({ behavior: "smooth", block: "start" }), 220);
}

function renderRiskSummary(risks) {
  const summary = document.querySelector("#risk-summary");
  const items = [
    [risks.high, "alto", "high"],
    [risks.medium, "médio", "medium"],
    [risks.low, "baixo", "low"],
  ];
  const visibleItems = items.filter(([count]) => count > 0);

  if (!visibleItems.length) {
    summary.innerHTML = '<span class="empty">nenhuma pendência</span>';
    return;
  }

  summary.replaceChildren(
    ...visibleItems.map(([count, label, className]) => {
      const item = document.createElement("span");
      item.className = className;
      item.textContent = `${count} ${label}`;
      return item;
    }),
  );
}

async function scanUrl(url) {
  const response = await fetch(API_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url }),
  });

  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    const message =
      typeof body.detail === "string"
        ? body.detail
        : "O servidor não conseguiu processar a URL informada.";
    throw new Error(message);
  }
  return body;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const url = normalizeUrl(input.value);

  clearError();
  if (!url) {
    showError("Informe um endereço válido para iniciar o diagnóstico.");
    return;
  }

  input.value = url;
  setLoading(true);
  startProgress();

  try {
    const data = await scanUrl(url);
    stopProgress();
    renderResults(data);
  } catch (error) {
    clearInterval(progressTimer);
    scanProgress.classList.remove("visible");
    showError(error.message);
  } finally {
    setLoading(false);
  }
});

document.querySelector("#new-scan").addEventListener("click", () => {
  results.classList.remove("visible");
  input.focus();
  window.scrollTo({ top: 0, behavior: "smooth" });
});
