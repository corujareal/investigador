"""
Risk Engine.

Risk é DIFERENTE de Confidence (seção 16 da especificação recebida):
  - Confidence responde: "quão confiável é essa descoberta em si?"
  - Risk responde: "se essa descoberta for real, quão importante ela é?"

Uma descoberta pode ser, ao mesmo tempo, alta confiança + baixo risco
(ex.: confirmamos com certeza que o site usa nginx — isso é 100% verdade
e não importa quase nada), ou média confiança + alto risco potencial
(ex.: um dork bateu numa possível chave AWS exposta — ainda não confirmado,
mas se for real, é grave).

Fórmula documentada (soma até 100 pontos, quatro componentes):

  Exposure     (0-40) — baseado na severidade do dork que gerou o achado
  Sensitivity  (0-30) — baseado em quão sensível é a CATEGORIA do achado
                        (credenciais/segredos de nuvem pesam muito mais
                        que um endpoint técnico genérico)
  Persistence  (0-15) — achados CONFIRMADOS manualmente (Modo Manual)
                        pesam mais que uma indicação automática ainda não
                        verificada por ninguém
  Confidence   (0-15) — contribuição direta da confiança estimada

Isso é uma primeira versão deliberadamente simples e transparente — cada
peso está documentado aqui, não escondido dentro de um cálculo opaco.
"""
from __future__ import annotations

from typing import Any, Dict

EXPOSURE_BY_SEVERITY: Dict[str, int] = {"HIGH": 40, "MEDIUM": 25, "LOW": 10, "INFO": 5}

SENSITIVITY_BY_CATEGORY: Dict[str, int] = {
    "credentials": 30,
    "cloud-secrets": 30,
    "configuration": 22,
    "backups": 22,
    "paste-sites": 20,
    "files": 18,
    "cloud": 16,
    "repositories": 16,
    "exposure": 14,
    "directories": 14,
    "logs": 14,
    "vulnerabilities": 12,
    "documents": 12,
    "custom": 15,
    "technology": 8,
    "indexes": 8,
    "subdomains": 6,
}
DEFAULT_SENSITIVITY = 12

# Achados automáticos ("potencial") começam com confiança moderada — é uma
# indicação real de que o buscador achou algo, mas ninguém confirmou o
# conteúdo. Achados marcados como CONFIRMADO no Modo Manual sobem bastante,
# porque um humano de fato abriu o link e verificou.
CONFIDENCE_BY_STATUS: Dict[str, int] = {
    "NEW": 55,
    "CONFIRMED": 95,
    "FALSE_POSITIVE": 0,
    "RESOLVED": 40,
    "IGNORED": 30,
}


def estimate_confidence(finding_status: str) -> int:
    return CONFIDENCE_BY_STATUS.get(finding_status, 55)


def compute_finding_risk(severity: str, category: str, finding_status: str = "NEW") -> Dict[str, Any]:
    exposure = EXPOSURE_BY_SEVERITY.get(severity, 10)
    sensitivity = SENSITIVITY_BY_CATEGORY.get(category, DEFAULT_SENSITIVITY)
    confidence = estimate_confidence(finding_status)

    persistence = 15 if finding_status == "CONFIRMED" else (5 if finding_status == "NEW" else 0)
    confidence_component = round(confidence * 0.15)

    total = exposure + sensitivity + persistence + confidence_component
    return {
        "score": min(100, total),
        "confidence": confidence,
        "breakdown": {
            "exposure": exposure,
            "sensitivity": sensitivity,
            "persistence": persistence,
            "confidence": confidence_component,
        },
    }


def aggregate_risk(findings: list) -> Dict[str, Any]:
    """Resumo de risco para uma análise inteira: risco geral (o maior
    achado individual, não a soma — um único achado crítico não deve ser
    diluído pela média de dezenas de achados de baixo risco) e contagem
    por faixa."""
    if not findings:
        return {"overall": 0, "high": 0, "medium": 0, "low": 0}

    scores = [f["score"] for f in findings]
    high = sum(1 for s in scores if s >= 70)
    medium = sum(1 for s in scores if 40 <= s < 70)
    low = sum(1 for s in scores if s < 40)
    return {"overall": max(scores), "high": high, "medium": medium, "low": low}
