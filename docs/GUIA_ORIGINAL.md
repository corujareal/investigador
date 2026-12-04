# investigador


Plataforma local de **OSINT, análise de superfície de exposição e descoberta
de informações publicamente indexadas**. Roda 100% na sua máquina — nada é
enviado para servidores de terceiros além das consultas públicas que você
mesmo decide abrir (WHOIS/RDAP, crt.sh, e opcionalmente uma API de busca que
você configurar).

Compatível com **Arch Linux** (e derivados), **Debian/Ubuntu** (e derivados)
e **Termux**.

## Instalação

```bash
git clone <este-repositorio> investigador
cd investigador
chmod +x install.sh
./install.sh
```

> **Importante: NÃO rode com `sudo ./install.sh` nem como root.** O script já
> usa `sudo` sozinho, internamente, só quando precisa instalar pacotes do
> sistema (via `apt`/`pacman`). Se você rodar o script inteiro como root, tudo
> (incluindo o comando `investigador`) vai parar dentro de `/root/...` em vez
> da sua pasta de usuário, e o comando não vai funcionar no seu terminal
> normal. O instalador detecta isso e recusa rodar como root — mas se você já
> instalou assim por engano, veja **Troubleshooting** abaixo.

O instalador:

1. detecta sua distro (Arch / Debian-Ubuntu / Termux);
2. instala `python3` e `pip` via o gerenciador de pacotes do sistema, se necessário;
3. instala as dependências Python (`--user`, com fallback automático para
   `--break-system-packages` em distros com PEP 668) — **você nunca precisa
   criar ou ativar uma venv manualmente**;
4. gera a base de dorks, se ainda não existir;
5. registra o comando `investigador` no seu PATH.

## Uso

```bash
investigador
```

Isso sobe um servidor local em `127.0.0.1` (porta padrão `8765`, configurável)
e abre automaticamente seu navegador na interface. Para não abrir o
navegador ou trocar a porta nesta execução:

```bash
investigador --no-browser --port 9000
```

## Desinstalação

```bash
./uninstall.sh
```

## Arquitetura

```
app/
├── main.py            # aplicação FastAPI
├── run.py             # entrypoint (sobe uvicorn + abre navegador)
├── config.py           # configurações persistentes (JSON)
├── db.py                # camada SQLite (analyses, assets, provider_results, dork_results, evidence...)
├── models.py            # schemas Pydantic
├── modules/
│   ├── normalizer.py         # normalização de URL/domínio/IP
│   ├── provider.py           # arquitetura de Provider — timeout/retry/status estruturado
│   ├── dns_intel.py          # DNS/IP intelligence
│   ├── whois_rdap.py         # WHOIS + RDAP
│   ├── techfingerprint.py    # Technology Fingerprinting Engine (165+ assinaturas)
│   ├── subdomains.py         # descoberta de subdomínios (crt.sh)
│   ├── dork_engine.py        # Dork Intelligence Engine (pause/resume, circuit breaker)
│   ├── search_providers.py   # verificação via DuckDuckGo / SearXNG / Serper / Google CSE / Bing
│   ├── person_osint.py       # Person OSINT (fontes públicas)
│   └── exporter.py           # exportação JSON/CSV/HTML/PDF
├── routers/             # endpoints FastAPI (target, dorks, manual, history, settings, person, export)
├── data/
│   ├── dorks/                # base de milhares de dorks, por categoria (JSON)
│   └── tech_signatures.json  # assinaturas de tecnologias
├── scripts/             # geradores/atualizadores das bases (dorks, tech signatures)
├── static/              # frontend SPA (HTML/CSS/JS puro, sem build step)
└── tests/                # testes automatizados (pytest + pytest-asyncio)
```

Dados do usuário (histórico, configurações, banco SQLite) ficam em
`~/.local/share/investigador/data`, separados do código instalado em
`~/.local/share/investigador/opt`.

### Modelo de dados

Cada scan (`analyses`) alimenta três tabelas centrais:

- **`assets`** — ativos descobertos (domínio, subdomínio, IP, tecnologia,
  organização...), **deduplicados** por `(analysis_id, type, value)`. Se o
  mesmo subdomínio aparece via DNS e via Certificate Transparency, vira uma
  linha só, com as duas fontes acumuladas e a maior confiança observada.
- **`provider_results`** — o resultado bruto de cada execução de provider
  (DNS, RDAP, crt.sh, fingerprinting...), com status estruturado
  (`OK` / `NO_RESULT` / `UNAVAILABLE` / `FAILED` / `TIMEOUT`), latência e
  erro — é isso que alimenta o painel de **Provider Health** e o cálculo de
  **Coverage** na aba Attack Surface.
- **`dork_results`** — achados do Dork Engine (automático ou do Modo
  Manual), tratados como **indicação** ("Potencial Exposição"), nunca como
  confirmação automática — ver seção de Findings abaixo.

### Provider Architecture

Toda coleta externa (DNS, RDAP, fingerprinting, subdomínios) passa por
`modules/provider.py`: timeout configurável, uma retentativa automática, e
retorno sempre estruturado — nunca uma exceção crua. Um provider que trava
ou falha nunca derruba o resto do scan; ele aparece como `TIMEOUT`/`FAILED`
no Provider Health e o scan segue para os próximos estágios.

## Modo Manual

Além do scan automático, existe uma aba **Modo Manual** que carrega a base
inteira (milhares de dorks) já com o domínio-alvo preenchido — sem rodar
nenhuma verificação automática. Você filtra por categoria/severidade/busca,
clica em "abrir" para conferir cada consulta você mesmo no navegador e, se
quiser, anota quantos resultados encontrou. O que você marcar fica salvo na
mesma análise (aparece no Histórico e pode ser exportado em
JSON/CSV/HTML/PDF, junto com qualquer outro dado da análise). É a forma de
ter certeza sobre os resultados sem depender de nenhum scan automatizado.

## Dork Intelligence Engine

A base já vem com **milhares de dorks** organizados em 15 categorias
(exposure, files, documents, credentials, repositories, paste-sites, cloud,
directories, technology, vulnerabilities, subdomains, backups,
configuration, logs, indexes), cada um com metadados completos (id,
categoria, nome, template, descrição, severidade, tags, tipo, fonte,
ativo/inativo). Rode `python3 app/scripts/generate_dorks.py` para
regenerar/atualizar a base sem tocar no restante do código.

Por padrão, o Investigador já **verifica sozinho** cada dork via
**DuckDuckGo HTML** (`html.duckduckgo.com/html/`) — a mesma página que você
abriria manualmente no navegador, sem precisar de conta, chave de API ou
qualquer cadastro. Só os dorks que realmente retornam algo aparecem na
tela, já ordenados por severidade, com a contagem de resultados e um botão
para abrir a consulta. Ele nunca faz scraping agressivo: a concorrência é
limitada, há um pequeno atraso entre requisições, e se o buscador começar a
bloquear repetidamente (ex.: HTTP 429/403 seguidos), o scan **para sozinho**
em vez de insistir — isso fica sinalizado na tela como scan parcial. Para
volumes grandes ou uso muito frequente, você pode opcionalmente configurar
em Configurações uma API oficial (Google Programmable Search / Custom
Search JSON API, ou Bing Web Search API) para uma verificação mais rápida e
estável — mas isso nunca é obrigatório.

## Escopo e limites (por design)

Esta ferramenta foi construída para **OSINT e descoberta de informação
publicamente indexada**, não para exploração de vulnerabilidades. Ela
deliberadamente **não** implementa:

- bypass de CAPTCHA ou de rate limit dos buscadores;
- acesso a contas privadas ou coleta de credenciais de terceiros;
- exploração automática de vulnerabilidades;
- técnicas de scraping que contornem mecanismos de segurança dos serviços
  consultados.

Use apenas contra alvos que você tem autorização para analisar.

## Troubleshooting

**"PermissionError" ao configurar o SearXNG durante a instalação**
O container do SearXNG roda internamente com um usuário próprio — o
`settings.yml` que ele gera no volume montado (`~/.local/share/investigador/searxng/`)
fica pertencendo a esse usuário do container, não ao seu usuário no host.
Isso **não tem relação com rodar como root ou não** — é assim que bind
mounts do Docker funcionam. A partir desta versão, o instalador já corrige
isso sozinho (`chown` automático antes de editar o arquivo) e nunca mais
derruba a instalação inteira se isso falhar — na pior das hipóteses, ele
avisa e segue usando o provedor padrão (DuckDuckGo). Se mesmo assim quiser
corrigir manualmente:

```bash
sudo chown -R $(id -u):$(id -g) ~/.local/share/investigador/searxng
./install.sh   # roda de novo pra habilitar o JSON e subir o container certo
```

**"bash: investigador: command not found" mesmo depois de instalar**
Geralmente significa que o instalador rodou como root por engano (ex.: `sudo
./install.sh`). Sinal claro: os logs da instalação mostram caminhos como
`/root/.local/bin` em vez de `/home/seu_usuario/.local/bin`. Para corrigir:

```bash
# 1. Remova a instalação feita como root:
sudo rm -rf /root/.local/share/investigador /root/.local/bin/investigador

# 2. Rode o instalador de novo, SEM sudo, como seu usuário normal:
cd ~/Downloads/investigador   # ou onde você extraiu o .zip
./install.sh

# 3. Se o PATH ainda não pegar automaticamente:
source ~/.bashrc     # ou ~/.zshrc, dependendo do seu shell
investigador
```

**"ModuleNotFoundError: No module named 'app'"**
Isso acontece se você tentar rodar `python3 run.py` de dentro da própria
pasta `app/`, ou `python3 app/run.py` fora da raiz do projeto. Depois da
instalação normal, você nunca precisa fazer isso — basta rodar `investigador`.
Se quiser rodar direto do código-fonte (sem instalar), rode a partir da raiz
do projeto:

```bash
cd investigador   # a pasta que contém a pasta app/
python3 -m app.run
```

## Testes

```bash
python3 -m pip install --user pytest
python3 -m pytest app/tests/ -v
```

## Créditos e identidade visual

A ferramenta exibe a marca Tandai Security na navegação e na tela **Créditos**.
Essa tela identifica o produto como Investigador e apresenta a atribuição:

**Propriedade de Tandai Security**

A imagem original recebida está preservada em
`app/static/img/tandai-security-original.jpg`; as variantes de interface e
créditos ficam no mesmo diretório.
