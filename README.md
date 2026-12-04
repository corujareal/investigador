<div align="center">

<img src="assets/banner.svg" alt="INVESTIGADOR — Tandai Security" width="880">

# INVESTIGADOR // 2.6.0

**Local OSINT & External Exposure Intelligence**

![Version](https://img.shields.io/badge/version-2.6.0-C40233?style=for-the-badge&labelColor=101010)
![Python](https://img.shields.io/badge/Python-101010?style=for-the-badge&logo=python&logoColor=C40233)
![FastAPI](https://img.shields.io/badge/FastAPI-101010?style=for-the-badge&logo=fastapi&logoColor=C40233)
![SQLite](https://img.shields.io/badge/SQLite-101010?style=for-the-badge&logo=sqlite&logoColor=C40233)
![Local](https://img.shields.io/badge/Local--first-C40233?style=for-the-badge&labelColor=101010)

**OBSERVE. CORRELATE. VERIFY.**

[Visão geral](#visão-geral) · [Instalação](#instalação) · [Arquitetura](#arquitetura) · [Segurança](#segurança-e-privacidade) · [Testes](#testes)

</div>

> **Estado do repositório:** apresentação inicial publicada. A importação do código-fonte organizado ainda está pendente; os comandos abaixo documentam a estrutura preparada, não uma instalação disponível neste repositório neste momento.

---

## ![01](https://img.shields.io/badge/01-OVERVIEW-C40233?style=for-the-badge&labelColor=101010)

### Visão geral

O Investigador é uma aplicação web local para pesquisa OSINT, inventário de ativos e análise de possíveis exposições em fontes públicas. O backend FastAPI oferece uma API para uma SPA em HTML, CSS e JavaScript, sem etapa de build; o histórico e as configurações são mantidos localmente.

| Componente | Finalidade |
| --- | --- |
| Dashboard | Visão geral das análises e indicadores |
| Website OSINT | DNS, WHOIS/RDAP, identificação de tecnologias e subdomínios |
| Attack Surface | Inventário de ativos, relações e estado dos provedores |
| Revisão de achados | Triagem de indícios e registro de evidências |
| Histórico | Consulta e comparação de análises anteriores |
| Exportação | Relatórios JSON, CSV, HTML e PDF |
| Configurações | Temas, cache e parâmetros de coleta |

Os módulos de consulta e revisão manual existentes devem ser usados somente para ativos autorizados e auditoria da própria exposição. A aplicação não transforma um indício em vulnerabilidade comprovada automaticamente.

## ![02](https://img.shields.io/badge/02-SETUP-C40233?style=for-the-badge&labelColor=101010)

### Instalação

Ambientes previstos pelo projeto: Arch Linux e derivados, Debian/Ubuntu e derivados, Android/Termux. O funcionamento em cada distribuição depende da disponibilidade das dependências. Python 3.10+ é recomendado.

**Após a importação do código-fonte (ambiente virtual recomendado):**

```bash
git clone https://github.com/corujareal/investigador.git
cd investigador
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m app.run --no-browser
```

A interface abre em `http://127.0.0.1:8765` por padrão; o programa pode selecionar outra porta livre. O servidor pode ser interrompido com Ctrl+C.

**Instalador existente:** `bash installer/install.sh` (ou `bash install.sh`) registra o comando `investigador`. Revise o script antes de executá-lo: ele pode instalar pacotes, modificar o PATH e configurar Docker/SearXNG. Não o execute inteiro como root. A rota manual em ambiente virtual evita alterar o Python do sistema.

```bash
investigador --no-browser --port 9000
```

A desinstalação usa `bash installer/uninstall.sh`; o script pergunta antes de excluir histórico e configurações. Faça backup dos dados relevantes.

## ![03](https://img.shields.io/badge/03-ARCHITECTURE-C40233?style=for-the-badge&labelColor=101010)

### Arquitetura

```text
investigador/
├── app/
│   ├── main.py             # FastAPI / middleware
│   ├── run.py              # launcher Uvicorn
│   ├── config.py           # configuração local
│   ├── db.py               # persistência SQLite
│   ├── models.py           # schemas Pydantic
│   ├── modules/            # inteligência, correlação e exportação
│   ├── routers/            # endpoints da API
│   ├── data/               # bases utilizadas em runtime
│   ├── static/             # interface web e identidade visual
│   ├── scripts/            # manutenção das bases
│   └── tests/              # testes do backend
├── installer/              # instalação / desinstalação
├── assets/                 # banner do repositório
├── docs/                   # documentação histórica
├── install.sh              # wrapper de compatibilidade
├── uninstall.sh            # wrapper de compatibilidade
├── requirements.txt
├── requirements-dev.txt
├── pytest.ini
├── VERSION
└── README.md
```

```text
Browser / SPA
     |
  FastAPI ----> Providers de fontes públicas
     |                  |
  SQLite <--------------+
     |
  Histórico / triagem / relatórios
```

O instalador separa código (`~/.local/share/investigador/opt`) e dados (`~/.local/share/investigador/data`). A execução direta respeita as variáveis de configuração de diretório de dados existentes.

## ![04](https://img.shields.io/badge/04-BOUNDARIES-C40233?style=for-the-badge&labelColor=101010)

### Segurança e privacidade

- Mantenha o servidor limitado a loopback (127.0.0.1); ele foi projetado como aplicativo local de usuário único, não como serviço público autenticado.
- Consultas externas podem enviar dados do alvo aos provedores escolhidos.
- Use apenas ativos próprios ou explicitamente autorizados; respeite a privacidade e os limites dos serviços.
- Achados automáticos requerem revisão; ausência de resultados não prova ausência de exposição.
- Antes de uma distribuição pública, revise as bases de consultas, os módulos de pesquisa de pessoas, dependências e credenciais, além das proteções de entrada e rede.

## ![05](https://img.shields.io/badge/05-VALIDATION-C40233?style=for-the-badge&labelColor=101010)

### Testes

Após importar o código, em ambiente virtual isolado:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest app/tests/ -v
bash -n installer/install.sh
bash -n installer/uninstall.sh
```

A suíte existente inclui testes de normalização, provedores, persistência, cache, triagem, correlação e proteção SSRF. A reorganização foi verificada estaticamente; a execução e a instalação real ainda não foram validadas nesta revisão.

## ![06](https://img.shields.io/badge/06-IDENTITY-C40233?style=for-the-badge&labelColor=101010)

<div align="center">

**INVESTIGADOR // TANDAI SECURITY**

Propriedade de Tandai Security, conforme atribuição presente na versão original.

[corujareal](https://github.com/corujareal) · [RavenEye](https://github.com/corujareal/Raven-Eye) · [NETSENTINEL](https://github.com/corujareal/NETSENTINEL)

![EOF](https://img.shields.io/badge/CASE-CLOSED-C40233?style=for-the-badge&labelColor=101010)

</div>
