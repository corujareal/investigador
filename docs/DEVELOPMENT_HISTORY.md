# Relatório — Investigador → OSINT + External Attack Surface Intelligence

**Data:** 08/09/2026
**Escopo desta rodada:** Fase 1 (Auditoria) → Fase 2 (Estabilidade) → Fase 3 (Core Intelligence: Asset Model + Provider Architecture) → fatias das Fases 4 e 5 (distinção Potential/Confirmed Exposure, Attack Surface na GUI).

**Escopo explicitamente NÃO coberto nesta rodada** (ver seção Limitations): Asset Graph visual, Correlation Engine, Risk Engine com score documentado, Timeline/diff de histórico, monitoramento recorrente, triagem de findings (confirm/false positive/resolve), Evidence Viewer dedicado, Report Generator com Executive Summary/Limitations, cache com TTL, busca global, auditoria de segurança formal (SSRF/injection), CLI. A especificação recebida pede uma transformação de várias semanas; entregar tudo superficialmente violaria a própria regra 56 do documento ("não criar fake features"). Preferi entregar uma fatia real, testada, coerente com a ordem de implementação pedida (seção 62), a fingir 66 seções completas.

---

## ARCHITECTURE

**O que já existia:** FastAPI + Uvicorn servindo API e uma SPA estática (HTML/CSS/JS puro, sem build step) na mesma origem em `127.0.0.1`. SQLite local. Local-first de verdade — nenhuma dependência obrigatória de infraestrutura externa.

**O que mudou:**
- Novo módulo `app/modules/provider.py`: formaliza a "Provider Architecture" pedida na seção 10. Todo provider agora devolve um `ProviderResult` estruturado (`status`: `OK | NO_RESULT | UNAVAILABLE | FAILED | TIMEOUT`, `duration_ms`, `error`) em vez de deixar uma função lançar exceção crua ou travar. Timeout + 1 retentativa automática por padrão.
- Pipeline de scan (`routers/target.py`) reescrito para passar DNS, WHOIS/RDAP, Technology Fingerprinting e descoberta de subdomínios pelo wrapper de provider, gravando cada execução em `provider_results` (nova tabela).
- Novo modelo de dados: `assets` (deduplicado) — ver seção DATABASE.

**O que NÃO mudou (de propósito):** a estrutura geral de pastas, o jeito de subir a aplicação (`python3 -m app.run`), o SPA sem build step, os módulos de coleta em si (dns_intel, whois_rdap, techfingerprint, subdomains) — só a camada que os invoca.

---

## BACKEND

- `_run_pipeline` (routers/target.py) agora é resiliente por estágio: cada provider que falha/trava fica isolado, registrado com status próprio, e o pipeline **continua** para o próximo estágio — exatamente o comportamento pedido na seção 9 (scans parciais) e seção 32 (provider health).
- Efeito colateral real e importante: a consulta WHOIS via socket, que antes podia **travar indefinidamente** contra alvos que não respondem, agora é limitada a `timeout × (1 + retries)` (por padrão ~24s) pelo wrapper de provider. Isso foi validado empiricamente durante os testes desta sessão (ver TESTS).
- Novos endpoints: `GET /api/target/analyze/{id}/assets` (lista + contagem por tipo), e `GET /api/target/analyze/{id}` agora também devolve `assets` e `provider_results`.
- Mantidos sem alteração de contrato: `/api/target/analyze`, `/pause`, `/resume`, `/stop`, `/progress`, `/api/manual/*`, `/api/dorks/*`, `/api/history`, `/api/settings`, `/api/export/*`.

---

## GUI

- Nova aba **Attack Surface**: Coverage (%), contagem de ativos por tipo (Domínios/Subdomínios/IPs/URLs/Certificados/Tecnologias/Organizações), painel de **Provider Health** (provider, categoria, status, latência, erro) e tabela de ativos filtrável por tipo.
- Dashboard ganhou atalho direto para a Attack Surface.
- Resultados de dorks automáticos agora rotulados explicitamente como **"POTENCIAL"** (seção 18 da especificação — não confundir indicação com confirmação), com nota explicando que precisa abrir o link antes de tratar como confirmado.
- Modo Manual: quando você marca um resultado > 0, a linha ganha um selo **"CONFIRMADO"** — distinguindo visualmente o que foi verificado por um humano do que é só uma indicação automática.
- Arquitetura de persistência entre abas (de uma rodada anterior desta conversa) continua intacta e foi revalidada.

**Não implementado ainda:** Asset Graph (visualização de relações), Timeline visual, Risk Dashboard, Evidence Viewer dedicado, busca global, filtros combinados em todas as telas.

---

## DATABASE

Duas tabelas novas, sem quebrar nada existente:

```sql
assets (id, analysis_id, type, value, source, confidence, status, first_seen, last_seen, metadata_json)
  UNIQUE(analysis_id, type, value)

provider_results (id, analysis_id, provider, category, status, duration_ms, error, created_at)
```

`assets` deduplica de verdade: se o mesmo subdomínio for visto por DNS e por
crt.sh, vira **uma linha**, com as fontes acumuladas (`"crt.sh,dns"`) e a
maior confiança observada — testado explicitamente (`test_assets.py`).

Índices adicionados: `idx_assets_analysis`, `idx_assets_type`,
`idx_provider_results_analysis`.

**Não feito:** migrações formais (o schema usa `CREATE TABLE IF NOT EXISTS`,
suficiente para esse estágio mas não é um sistema de migração versionado),
tabela dedicada de `findings` (hoje `dork_results` faz esse papel de forma
parcial), tabela de `timeline_events`.

---

## OSINT

- Technology Fingerprinting: de 39 para **165 assinaturas**, cobrindo 19
  categorias (e-commerce, pagamento, chat ao vivo, automação de marketing,
  hospedagem/PaaS, fóruns, geradores de site estático, mapas, vídeo, fontes,
  além das categorias originais). Detecção agora também via **cookies**
  (ex.: PerimeterX, Akamai Bot Manager, DataDome) e via **CNAME do DNS**
  (detecta hospedagem mesmo quando o HTTP falha).
- Dork Engine: 5.182 dorks, incluindo uma categoria curada à mão
  (`cloud-secrets`: Terraform state, kubeconfig, Ansible Vault, padrões de
  chave AWS/Slack/Stripe) em vez de só combinatória.
- Verificação de dorks: DuckDuckGo HTML por padrão (sem API), com
  circuit breaker + backoff. SearXNG (auto-hospedado, grátis e ilimitado)
  e Serper.dev como alternativas para quem quer mais velocidade/confiança.
  Google CSE e Bing mantidos só para quem já possui chave antiga (ambos
  fecharam para cadastro novo).

---

## ATTACK SURFACE

Antes: subdomínios/IPs/tecnologias existiam só como blobs JSON soltos
dentro de `evidence`, sem deduplicação entre fontes, sem visão agregada.

Depois: tabela `assets` deduplicada + aba dedicada na GUI mostrando
contagem por tipo, tabela filtrável, e Coverage (% de providers que
completaram com sucesso). Validado em teste end-to-end real: 6 ativos
únicos descobertos para `example.com` (1 domínio, 4 IPs, 1 tecnologia),
Coverage 75% (3 de 4 providers OK, WHOIS deu timeout).

**Não feito:** Asset Graph (visualização de nós/relações), correlação
automática entre ativos (ex.: "esse IP + essa tecnologia + esse dork
pertencem ao mesmo contexto").

---

## EVIDENCE

A tabela `evidence` já existente (module, finding, confidence, source_kind,
detail_json) continua sendo a base de evidências por análise. O que mudou
foi garantir que toda gravação em `assets` carregue a fonte e a confiança
junto — mas não construí um **Evidence Viewer dedicado** (tela específica
por evidência com source/URL/timestamp/provider/status HTTP) nem um
`Finding` formal ligado 1:1 a evidências múltiplas. Isso seria a Fase 4
completa, não coberta aqui.

---

## CORRELATION

**Não implementado.** A especificação pede um motor de correlação real
(ex.: reconhecer que um subdomínio, seu IP, a tecnologia detectada nesse IP
e um dork encontrado pertencem ao mesmo contexto). Isso exige um design
próprio (provavelmente um grafo de propriedades) que não caberia com
qualidade dentro desta rodada — prefiro sinalizar isso claramente a
entregar uma versão rasa que pareça correlação mas não seja.

---

## RISK

**Não implementado como conceito separado de Confidence.** Hoje a
"severidade" dos dorks (HIGH/MEDIUM/LOW/INFO) funciona como um proxy, mas
não existe um Risk Score documentado e calculado (Exposure + Sensitivity +
Persistence + Confidence, como no exemplo da especificação). Isso é
trabalho de Fase 6 e requer decidir o algoritmo com cuidado antes de
implementar — não fiz isso às pressas.

---

## HISTORY

Inalterado nesta rodada: `GET /api/history` continua listando análises
passadas (incluindo as novas com assets/provider_results, já que usam a
mesma tabela `analyses`). **Não implementado:** diff entre scans
(+N subdomínios, -N removidos, findings resolvidos), timeline visual,
monitoramento recorrente (Fase 43).

---

## TESTS

23 testes automatizados passando (eram 13 antes desta rodada):

- `test_assets.py` (novo): deduplicação real, acumulação de fontes,
  isolamento entre análises.
- `test_provider.py` (novo): sucesso, `None` vira `NO_RESULT`, timeout
  **limitado no tempo** (não trava), exceção vira `FAILED` sem derrubar o
  processo, retentativa funciona, helper `unavailable()`.
- Suíte anterior (normalizer, dork_engine) intacta.

Além dos testes automatizados, validei manualmente com um scan real de
ponta a ponta (via curl e via um cliente jsdom simulando cliques reais no
navegador) contra `example.com`: pipeline completo, Attack Surface
populada corretamente, Provider Health mostrando o timeout real do WHOIS,
Coverage calculado certo, e nenhuma regressão nos fluxos existentes
(persistência entre abas, Modo Manual, categorias de dork).

**Não feito:** testes de integração ponta-a-ponta automatizados (os testes
manuais desta sessão não viraram testes de CI), testes de carga/performance,
testes de segurança automatizados (fuzzing de input, etc.), mocks de rede
para os providers (os testes de provider usam funções fake locais, não
mockam DNS/HTTP reais).

---

## SECURITY

Auditoria rápida, **não uma auditoria de segurança formal**:

- SQL injection: todas as queries usam parâmetros (`?`), nenhuma
  concatenação de string com input do usuário — verificado por inspeção
  em `db.py`.
- XSS: o frontend usa `escapeHtml()` consistentemente ao renderizar dados
  vindos da API antes de injetar em `innerHTML`.
- Path traversal: exports e endpoints usam `analysis_id` (inteiro) como
  chave, nunca um path fornecido pelo usuário.
- Command injection: nenhuma chamada de shell com input do usuário
  encontrada.
- SSRF: aqui a especificação genérica não se aplica 1:1 — é uma ferramenta
  local, mono-usuário, onde o próprio usuário escolhe o alvo
  intencionalmente (não é um servidor multi-tenant onde o usuário A
  poderia atacar a rede interna do usuário B através do servidor). Ainda
  assim, **não** há um bloqueio explícito contra o usuário apontar a
  ferramenta para `127.0.0.1`, `169.254.169.254` (metadata de cloud) ou
  faixas privadas — isso poderia gerar "achados" confusos (ex.: fingerprint
  da própria máquina do usuário). Isso é uma lacuna real, não corrigida
  nesta rodada.
- Secrets: chaves de API ficam em `settings.json` em texto plano no
  diretório de dados do usuário (não em variável de ambiente nem
  keyring) — aceitável para uma ferramenta local mono-usuário, mas vale
  documentar explicitamente (o README ainda não menciona isso).

**Não feito:** fuzzing de input, revisão de CORS (a API não define CORS
explícito — como é same-origin, o risco é baixo, mas não foi testado
formalmente), rate limiting na API local (dispensável para uso local
mono-usuário, mas não documentado como decisão consciente até agora).

---

## PERFORMANCE

- O achado mais concreto desta rodada: WHOIS podia travar indefinidamente
  (bug de confiabilidade, não só performance) — corrigido pelo timeout
  bounded do Provider wrapper.
- DNS agora roda em thread separada (`run_in_executor`) para não bloquear
  o event loop enquanto usa uma chamada de socket síncrona.
- Não fiz profiling formal (N+1 queries, requests duplicados) — o volume
  de dados por análise ainda é pequeno o suficiente (dezenas de assets,
  milhares de dorks só como definição estática) para não ser prioridade
  ainda.

---

## LIMITATIONS (o que falta, de forma explícita)

- Asset Graph (visualização de relações entre ativos)
- Correlation Engine
- Risk Engine com score documentado e separado de Confidence
- Timeline visual + diff de histórico entre scans
- Monitoramento recorrente (scans agendados)
- Finding triage (confirm / false positive / resolve / notas) na GUI
- Evidence Viewer dedicado
- Report Generator com Executive Summary, Coverage e Limitations no PDF/HTML
- Cache com TTL configurável por categoria
- Busca global na GUI
- Auditoria de segurança formal (SSRF contra IPs privados/metadata, fuzzing)
- CLI complementar (não existia antes; a especificação diz para não criar uma "gigante" só por completude — mantive essa decisão)

---

## BEFORE vs AFTER (comparação técnica)

| Aspecto | Antes | Depois |
|---|---|---|
| Modelo de dados de descobertas | Blobs JSON soltos em `evidence`, sem dedup | Tabela `assets` deduplicada por `(analysis_id, type, value)` |
| Falha de provider | Exceção podia propagar; WHOIS podia travar pra sempre | `ProviderResult` estruturado, timeout bounded, nunca derruba o scan |
| Visibilidade de saúde dos providers | Nenhuma | Tabela `provider_results` + painel "Provider Health" na GUI |
| Cobertura do scan | Não medida | `Coverage %` calculado (providers OK / total) |
| Linguagem de exposição | Resultado de dork = resultado, sem qualificador | "POTENCIAL" (automático) vs "CONFIRMADO" (Modo Manual) |
| Assinaturas de tecnologia | 39 | 165, + detecção via cookie e via CNAME |
| Base de dorks | 5.144, majoritariamente combinatória | 5.182, incluindo categoria curada `cloud-secrets` |
| Testes automatizados | 13 | 23 |
| GUI | 7 abas (Dashboard, Website OSINT, Person OSINT, Modo Manual, Dork Manager, Histórico, Configurações) | +1 aba (Attack Surface) |

---

## NOTAS (0–10)

| Categoria | Nota | Justificativa |
|---|---|---|
| Architecture | 6 | Provider Architecture real e testada; ainda falta Asset Graph, Correlation Engine e uma camada de Finding formal separada de dork_results. |
| OSINT | 7 | Fingerprinting bem mais completo (165 assinaturas, múltiplos sinais), Dork Engine grande e com uma categoria curada de alto valor; ainda dependente de scraping sem API por padrão, o que é uma limitação estrutural conhecida e comunicada. |
| Attack Surface Intelligence | 5 | Existe uma visão real e deduplicada agora (antes não existia nenhuma); falta o Graph e a correlação entre ativos que dariam o salto de "lista de ativos" para "inteligência de superfície". |
| Discovery | 6 | DNS, RDAP, crt.sh, fingerprinting e dorks cobrem bem o básico; só uma fonte de subdomínios (crt.sh) — a especificação pede múltiplas fontes (passive DNS, archives). |
| Correlation | 1 | Não implementado — nota reflete isso honestamente, não uma tentativa rasa. |
| Evidence | 5 | A estrutura de dados (module/confidence/source_kind/detail_json) já é boa; falta a experiência dedicada de visualizar evidência por achado. |
| Confidence | 6 | Já é um campo real e usado (fingerprinting, assets); calibração ainda é heurística simples, não um modelo formal. |
| Risk | 2 | Severidade de dork funciona como proxy, mas não existe um Risk Score real, documentado e separado de Confidence, como a especificação exige explicitamente. |
| GUI | 6 | Nova aba Attack Surface, distinção Potential/Confirmed, persistência entre abas robusta; faltam Graph, Timeline, Risk Dashboard, Evidence Viewer, busca global. |
| UX | 6 | Progresso real por estágio (não fake), pause/resume, empty states com orientação — pontos fortes já presentes antes desta rodada; navegação ainda não é "um clique até qualquer objeto" (sem busca global). |
| Reliability | 7 | Ganho real e mensurável nesta rodada: timeout bounded elimina uma trava indefinida real do WHOIS; providers isolados uns dos outros. |
| Testing | 6 | 23 testes automatizados, cobrindo os pontos novos com casos de falha/timeout/retry — mas ainda sem testes de integração de ponta a ponta automatizados nem mocks de rede formais. |
| Security | 4 | Nenhuma vulnerabilidade clássica óbvia encontrada na inspeção (SQLi/XSS/path traversal), mas isso não é uma auditoria formal, e a lacuna de SSRF-contra-rede-privada é real e não corrigida. |
| Performance | 5 | Um bug real de travamento indefinido corrigido; nenhum profiling formal feito ainda. |
| Reporting | 3 | Export já existia (JSON/CSV/HTML/PDF) mas não ganhou Executive Summary/Coverage/Limitations nesta rodada. |

---

## Como validar você mesmo

```bash
cd investigador
python3 -m pip install --user -r requirements-dev.txt
python3 -m pytest app/tests/ -v   # 23 testes
python3 -m app.run                # sobe a GUI em localhost
```

Depois, na GUI: rode uma análise em **Website OSINT**, e confira a aba
**Attack Surface** — ela deve mostrar os ativos deduplicados e o painel de
Provider Health em tempo real.

---

## ADENDO — Rodada 2 (correção de bugs relatados + continuação da Fase 4/6/7)

**Bugs corrigidos (relatados pelo usuário com prints reais):**

1. **SearXNG "não retornava nada"**: causa raiz era HTTP 403 (formato JSON
   desativado na instância) sendo tratado como falha genérica, sem disparar
   o circuit breaker — o scan gastava ~67 minutos martelando uma instância
   que nunca ia funcionar. Agora 403 do SearXNG é tratado como `blocked`
   (para rápido) e a mensagem de erro aponta exatamente a causa e a
   correção (o instalador com Docker já resolve isso automaticamente).
2. **Falso positivo no DuckDuckGo** (ex.: "site:youtube.com filetype:tar"
   "encontrando" 10 resultados que obviamente não existem): causa raiz era
   contar qualquer link retornado na página sem checar se o link é
   *de fato* do domínio pesquisado. Agora todo link é resolvido (inclusive
   desembrulhando o redirecionamento `/l/?uddg=` do DuckDuckGo) e só conta
   se o host bater com o domínio do dork — testado com um caso sintético
   reproduzindo exatamente esse cenário (`test_count_matching_hrefs_filters_out_unrelated_domains`).
   A mesma validação de host foi aplicada a Google CSE, Bing, Serper e SearXNG.
3. Ícones dos motores de busca: texto (DDG/G/B/SP/Y) trocado por selos
   circulares coloridos por motor.

**Pedido adicional implementado:** Docker + SearXNG agora fazem parte do
`install.sh` (baixa a imagem, gera e corrige a configuração para habilitar
JSON, sobe o container) e do launcher gerado (`investigador`) — toda vez
que você roda o comando, ele tenta iniciar o container automaticamente
antes de subir o app. Em Termux isso é pulado com um aviso claro (Android
não roda containers Linux) — nunca impede o resto da aplicação de funcionar.
Testado com um Docker simulado (mock) cobrindo: primeira instalação, reinstalação,
Docker ausente, e Termux — todos os quatro caminhos terminam sem travar o instalador.

**Continuação da especificação principal (seções 16/17/25/26/46):**

- **Risk Engine** (`app/modules/risk.py`): fórmula documentada e separada de
  Confidence — Exposure (0-40, da severidade) + Sensitivity (0-30, da
  categoria) + Persistence (0-15, confirmado pesa mais) + Confidence (0-15).
  Testado (9 testes), incluindo o caso "confirmar manualmente deve aumentar
  o risco" e "risco agregado usa o MÁXIMO, não a média" (um achado crítico
  não pode ser diluído por dezenas de achados de baixo risco).
- **Finding triage**: `dork_results` ganhou `finding_status`
  (NEW/CONFIRMED/FALSE_POSITIVE/RESOLVED/IGNORED) e `notes`, com endpoint
  dedicado e um seletor na tela de resultados — falsos positivos confirmados
  somem da lista padrão mas continuam existindo se pedidos explicitamente.
- **History diff / Timeline** (seção 25/26): novo endpoint que compara a
  análise atual com a mais recente concluída do mesmo alvo — novos ativos,
  ativos removidos, novos achados, achados resolvidos. Painel correspondente
  no Dashboard. Testado com duas análises reais do mesmo alvo em sequência.
- **Endurecimento leve contra alvo perigoso** (seção 46, adaptado à
  realidade de uma ferramenta local mono-usuário): bloqueia scans contra
  loopback, redes privadas RFC1918, link-local (inclui o endpoint de
  metadata de nuvem 169.254.169.254) e "localhost" — com mensagem
  explicando o motivo. Testado (7 casos, incluindo IPv6 `::1` e o caso que
  achei durante os próprios testes: "localhost" sem ponto não batia no
  regex de domínio e por isso não chegava a ser barrado pela mensagem
  certa — corrigido).

**Testes:** 56 passando (eram 31 no fim da rodada anterior).

**Ainda não feito** (mantém a lista da rodada 1): Asset Graph visual,
Correlation Engine, Evidence Viewer dedicado, Report Generator com
Executive Summary, cache com TTL, busca global, auditoria de segurança
formal (fuzzing, CORS), CLI.

---

## ADENDO — Rodada 3

**Bug real de falso positivo/negativo, achado e corrigido:** a regex que
extraía links dos resultados do DuckDuckGo exigia que `class="result__a"`
viesse ANTES de `href="..."` na tag `<a>`. HTML não garante essa ordem —
se o atributo `href` vier primeiro (comum), a extração falhava
silenciosamente e devolvia contagem errada (0 quando havia resultado, ou
via outro caminho, contagem de coisas que não eram o resultado certo).
Corrigido para casar a tag inteira independente da ordem dos atributos, e
também para aceitar múltiplas classes no mesmo atributo. Escrevi um teste
que reproduz literalmente o bug antigo
(`test_extract_ddg_hrefs_works_regardless_of_attribute_order`) pra garantir
que não volta. Também adicionei validação extra pra `filetype:` (o link
tem que bater com a extensão pedida, quando a URL tiver extensão) —
combinado com a validação de domínio já existente, isso ataca os dois
lados do problema (falso positivo E falso negativo) ao mesmo tempo.

**Tabela de resultados reestruturada** conforme pedido: lista única (não
mais agrupada por severidade), ordenada por **quantidade crescente**
(dorks mais raros/específicos primeiro), com as colunas Dork, Descrição,
Quantidade, Resultado (Potencial/Confirmado), Risco, Status (triagem) e
Navegador. Testado de ponta a ponta simulando cliques reais e confirmando
a ordem.

**Ícones dos navegadores:** não usei as logos reais do Google/DuckDuckGo/
etc. — reproduzir marca registrada de terceiros, ainda mais recolorindo
pra bater com o tema do app, é o tipo de coisa que evito por completo.
Como alternativa, cada motor ganhou uma **forma geométrica própria**
(círculo, hexágono, quadrado arredondado, losango, escudo) além da cor —
mais fácil de diferenciar num relance sem imitar identidade visual de
ninguém.

**Estética "hacker" mais confiável:** removi o efeito de glitch no título
(relatado como quebrado — a implementação anterior duplicava o texto por
cima do original sem escondê-lo, resultando em algo borrado em vez de um
glitch limpo). No lugar: sublinhado com brilho ao passar o mouse (CSS
simples, `transform: scaleX`, suportado em qualquer navegador). Adicionei
também: vinheta CRT sutil no fundo, prompt de terminal (`❯`) antes do
nome do alvo na topbar, e uma varredura animada no ícone da marca — todos
usando só `transform`/`opacity`/`background-position`, as três
propriedades CSS mais previsíveis de animar sem surpresas entre navegadores.

**Gráficos reais no Dashboard** (`app/static/js/charts.js` — SVG puro,
sem biblioteca externa): barras de achados por severidade, donut de
ativos por tipo, barras horizontais de latência por provider (usa os
tempos REAIS medidos em `provider_results` — inclusive mostra visualmente
quando o WHOIS trava e demora muito mais que os outros), e um gauge do
Risk Score geral. Testado com dados reais de uma análise (Modo Manual com
3 achados de quantidades diferentes) — confirmei via jsdom que os SVGs
renderizam com elementos gráficos de verdade e sem nenhum erro de JS.

**Testes:** 71 passando (eram 65).

---

## ADENDO — Rodada 4

**Busca global** (seção 35): campo na topbar, busca em análises/ativos/achados
simultaneamente com debounce, dropdown categorizado, clique navega direto
pra tela certa com o alvo já carregado. Testado de ponta a ponta via clique
real simulado (busca → dropdown aparece → clique → Dashboard carrega com o
alvo certo).

**Evidence Viewer** (seção 29): virou uma seção dedicada dentro da aba
Attack Surface (em vez de um item novo na barra lateral, que já estava
carregada) — cada evidência aparece como um card expansível com módulo,
achado, fonte (OFFLINE_SOURCE/LIVE_PUBLIC_SOURCE), confiança, timestamp e o
JSON bruto da descoberta.

**Report Generator** (seções 44/45): HTML, PDF e JSON agora trazem Resumo
Executivo (ativos + achados + coverage + risk score num parágrafo),
Coverage/Provider Health completo, e uma seção de **Limitations** gerada
automaticamente a partir dos providers que falharam/deram timeout/estavam
indisponíveis nesta análise específica — não é um texto fixo, reflete o
que realmente aconteceu no scan. Testado nos três formatos.

**Testes:** 76 passando (eram 71).

**Ainda não feito**: Asset Graph visual, Correlation Engine, auditoria de
segurança formal (fuzzing, CORS), CLI.

---

## ADENDO — Rodada 5

**Correlation Engine** (`app/modules/correlation.py`): implementado de
forma deliberadamente honesta em relação ao que os dados realmente
permitem. Em vez de fingir um grafo de correlação genérico, cruza
tecnologias detectadas com achados de dork cujo texto é consistente com
aquela tecnologia (ex.: WordPress detectado + "wp-config.php" encontrado
= correlação real, com a palavra-chave que gerou o match explícita). 6
testes cobrindo: correlação positiva, ausência de correlação quando não
há relação, achados de 0 resultados ignorados, múltiplas tecnologias,
ordenação por relevância. Aparece como seção própria na aba Attack
Surface.

**Asset Graph** (`app/static/js/assetgraph.js`): visualização SVG pura
(sem biblioteca), domínio no centro com subdomínios/IPs/tecnologias/
organização/certificados dispostos em arcos ao redor, ligados por linhas.
Documentei explicitamente a limitação real: o Investigador não rastreia
qual subdomínio resolve para qual IP específico, então o grafo mostra
"pertence à mesma investigação deste domínio", não relações nó-a-nó mais
finas — prefiro isso a fingir uma precisão que não existe. Clicar num nó
mostra os detalhes do ativo (tipo, valor, confiança, status). Testado com
dados reais (uma análise com 4 IPs + 1 tecnologia) via clique simulado —
5 nós renderizados, clique funcionando e mostrando o detalhe certo.

**Testes:** 82 passando (eram 76).

**Ainda não feito**: auditoria de segurança formal (fuzzing, revisão de
CORS), CLI (mantido fora de propósito, conforme a própria especificação
pede para não criar uma CLI grande só por completude). Com isso, das
peças originalmente listadas como pendentes, restam essencialmente só
itens de hardening/segurança formal e a CLI opcional — o núcleo funcional
da transformação (Asset Model, Provider Architecture, Evidence, Risk,
Correlation, Graph, History diff, Cache, Busca global, Report Generator)
está implementado e testado.

---

## ADENDO — Rodada 6 (Auditoria de Segurança Formal)

Esta rodada fechou o último item grande pendente. Auditoria feita por
inspeção sistemática + testes que realmente exercitam cada cenário.

### Vulnerabilidade real encontrada e corrigida: SSRF pós-resolução DNS

O guard anterior (`is_dangerous_target`) só validava o que o **usuário
digitava**. Isso deixava um furo real: um domínio público e perfeitamente
válido pode resolver para um endereço interno. Confirmei explorando o caso
concreto — `localtest.me` é um domínio registrado de verdade que aponta
para `127.0.0.1`, e passava direto pelo guard. O fingerprinting então
faria uma requisição HTTP contra a própria máquina do usuário achando que
investigava um alvo externo.

**Correção:** novas funções `is_dangerous_ip()` e
`any_resolved_ip_is_dangerous()` validam os IPs **depois** da resolução
DNS, e o pipeline aborta o scan nesse ponto — antes de qualquer requisição
HTTP. Se um domínio resolve para múltiplos IPs e apenas um é interno,
bloqueia mesmo assim. Validado end-to-end: o scan de `localtest.me` agora
aborta com `dns` sendo o único provider executado, registrando uma
evidência de segurança com o motivo.

### CSRF / DNS rebinding: corrigido

A API roda em 127.0.0.1 sem autenticação (correto para ferramenta local
mono-usuário), mas isso significava que qualquer página aberta no
navegador poderia disparar POSTs para iniciar scans, apagar histórico ou
reconfigurar a ferramenta. O navegador bloquearia a leitura da resposta
(não há CORS liberado — verifiquei), mas a ação já teria acontecido.

**Correção:** middleware com duas defesas — validação de `Origin` em
métodos que alteram estado (POST/PUT/DELETE/PATCH), e validação do header
`Host` (bloqueia DNS rebinding). Testei os 5 cenários: GET normal (200),
POST da própria interface (200), POST de origem externa (403 bloqueado),
Host de outro domínio (400 bloqueado), e curl local sem Origin (200 — uso
legítimo por script do próprio usuário continua funcionando).

### Verificado e considerado seguro

- **SQL injection:** todas as queries usam parâmetros `?`. A única
  f-string em SQL é `PRAGMA table_info({table})`, chamada exclusivamente
  com literais hardcoded no próprio código (nunca com input do usuário).
- **XSS:** auditei todas as 29 ocorrências de `innerHTML`. Todo dado
  vindo da API passa por `escapeHtml()`. As interpolações sem escape que
  encontrei são exclusivamente valores numéricos (contagens) e constantes
  do próprio código (cores, labels) — rastreei cada uma até a origem.
- **CORS:** o servidor não devolve `Access-Control-Allow-Origin`, então o
  navegador já bloqueia leitura cross-origin. Confirmado por requisição
  real com `Origin` externo.
- **Execução dinâmica:** nenhum uso de `eval`, `exec`, `pickle`,
  `os.system` ou `subprocess` no código.
- **Path traversal:** endpoints usam `analysis_id` (inteiro) como chave,
  nunca paths fornecidos pelo usuário.

### Limitações que permanecem (honestamente)

- Chaves de API ficam em texto plano em `settings.json` no diretório do
  usuário (não em keyring). Aceitável para ferramenta local
  mono-usuário, mas é uma escolha consciente, não um descuido.
- Não foi feito fuzzing automatizado de inputs.
- Não há rate limiting na API local (dispensável para uso mono-usuário).

**Testes:** 90 passando (eram 82). Regressão completa executada após o
middleware: persistência entre abas, modo manual, triagem e risco
continuam funcionando.
