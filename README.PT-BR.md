<div align="center">

[![English](assets/readme-lang/en.svg)](README.EN.md) [![Português](assets/readme-lang/pt.svg)](README.PT-BR.md)

<img src="assets/banner.svg" width="880" alt="INVESTIGADOR // 2.6.0">

# INVESTIGADOR // 2.6.0

**OSINT local e revisão de exposição autorizada**

![Version](assets/hud-tech-version.svg)
![Python](assets/hud-tech-python.svg)
![FastAPI](assets/hud-tech-fastapi.svg)
![SQLite](assets/hud-tech-sqlite.svg)
![Local](assets/hud-tech-local.svg)
[![GPL-3.0-only](assets/readme-lang/license.svg)](LICENSE)

![Documentação em português](assets/readme-lang/entry-pt.svg)

[Menu de idiomas](README.md)

</div>

![Português — documentação](assets/section-pt.svg)

## 01 // VISÃO GERAL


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

## 02 // INSTALAÇÃO


### Instalação

Ambientes previstos pelo projeto: Arch Linux e derivados, Debian/Ubuntu e derivados, Android/Termux. O funcionamento em cada distribuição depende da disponibilidade das dependências. Python 3.10+ é recomendado.

**Ambiente virtual recomendado:**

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

## 03 // ARQUITETURA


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

## 04 // LIMITES


### Segurança e privacidade

- Mantenha o servidor limitado a loopback (127.0.0.1); ele foi projetado como aplicativo local de usuário único, não como serviço público autenticado.
- Consultas externas podem enviar dados do alvo aos provedores escolhidos.
- Use apenas ativos próprios ou explicitamente autorizados; respeite a privacidade e os limites dos serviços.
- Achados automáticos requerem revisão; ausência de resultados não prova ausência de exposição.
- Antes de uma distribuição pública, revise as bases de consultas, os módulos de pesquisa de pessoas, dependências e credenciais, além das proteções de entrada e rede.

## 05 // VALIDAÇÃO


### Testes

Em ambiente virtual isolado:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest app/tests/ -v
bash -n installer/install.sh
bash -n installer/uninstall.sh
```

A suíte existente inclui testes de normalização, provedores, persistência, cache, triagem, correlação e proteção SSRF. A reorganização foi verificada estaticamente; a execução e a instalação real ainda não foram validadas nesta revisão.

## Identidade

INVESTIGADOR // TANDAI SECURITY. Propriedade de Tandai Security, conforme atribuição presente na versão original.


---

## Licença

O código original do projeto está sob [GPL-3.0-only](LICENSE). Consulte o aviso de escopo: [NOTICE](NOTICE).

<div align="center">

[Apoiar desenvolvimento](https://livepix.gg/corujareal) · [Coruja](https://github.com/corujareal) · [Menu de idiomas](README.md)

<img src="assets/footer.svg" width="880" alt="Coruja">

</div>
