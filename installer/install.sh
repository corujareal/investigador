#!/usr/bin/env bash
#
# Instalador do Investigador — plataforma local de OSINT.
#
# Compatível com:
#   - Arch Linux e derivados (Manjaro, EndeavourOS...)
#   - Debian/Ubuntu e derivados (Mint, Pop!_OS, Kali...)
#   - Termux (Android)
#
# O usuário NUNCA precisa criar ou ativar uma venv manualmente. Este script
# resolve as dependências do sistema, instala os pacotes Python necessários
# e registra o comando `investigador` no PATH. Depois disso, basta rodar:
#
#   investigador
#
# e o navegador abre sozinho apontando para a interface local.

set -euo pipefail

BOLD="\033[1m"; DIM="\033[2m"; RESET="\033[0m"
GREEN="\033[32m"; RED="\033[31m"; YELLOW="\033[33m"; CYAN="\033[36m"

log()  { echo -e "${CYAN}[investigador]${RESET} $1"; }
ok()   { echo -e "${GREEN}[ok]${RESET} $1"; }
warn() { echo -e "${YELLOW}[aviso]${RESET} $1"; }
err()  { echo -e "${RED}[erro]${RESET} $1" >&2; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# ---------------------------------------------------------------------------
# 0. Detectar plataforma e recusar execução como root/sudo
# ---------------------------------------------------------------------------
IS_TERMUX=false
if [ -n "${TERMUX_VERSION:-}" ] || [ -d "/data/data/com.termux" ]; then
    IS_TERMUX=true
fi

# Termux normalmente não roda como root (e não tem o conceito de sudo do
# jeito que Arch/Debian têm), então essa checagem só se aplica fora do Termux.
if ! $IS_TERMUX && [ "$(id -u)" -eq 0 ]; then
    err "Não rode este instalador como root nem com 'sudo ./install.sh'."
    err "Rode como seu usuário normal:  ./install.sh"
    err "(o script já usa 'sudo' internamente, sozinho, só para instalar pacotes do sistema quando necessário)"
    exit 1
fi

CODE_DIR="$HOME/.local/share/investigador/opt"
DATA_DIR="$HOME/.local/share/investigador/data"

PKG_MANAGER=""
if $IS_TERMUX; then
    PKG_MANAGER="pkg"
elif command -v pacman >/dev/null 2>&1; then
    PKG_MANAGER="pacman"
elif command -v apt >/dev/null 2>&1; then
    PKG_MANAGER="apt"
elif command -v apt-get >/dev/null 2>&1; then
    PKG_MANAGER="apt-get"
else
    warn "Não foi possível detectar automaticamente seu gerenciador de pacotes."
    warn "Certifique-se de ter python3, pip3 e um compilador C básicos instalados e prossiga."
fi

log "Plataforma detectada: $($IS_TERMUX && echo 'Termux' || echo "$(uname -s) (pkg manager: ${PKG_MANAGER:-desconhecido})")"

# ---------------------------------------------------------------------------
# 2. Garantir python3 + pip (+ ferramentas básicas de build, caso necessário)
# ---------------------------------------------------------------------------
install_system_deps() {
    case "$PKG_MANAGER" in
        pkg)
            log "Atualizando pacotes do Termux e instalando python..."
            pkg update -y >/dev/null 2>&1 || true
            pkg install -y python python-pip clang make libffi openssl >/dev/null 2>&1 || \
                pkg install -y python >/dev/null 2>&1
            ;;
        pacman)
            log "Instalando python/pip via pacman (pode pedir sua senha sudo)..."
            sudo pacman -S --needed --noconfirm python python-pip base-devel >/dev/null 2>&1 || \
                sudo pacman -S --needed --noconfirm python python-pip
            ;;
        apt|apt-get)
            log "Instalando python3/pip via apt (pode pedir sua senha sudo)..."
            sudo "$PKG_MANAGER" update -y >/dev/null 2>&1 || true
            sudo "$PKG_MANAGER" install -y python3 python3-pip python3-venv build-essential >/dev/null 2>&1 || \
                sudo "$PKG_MANAGER" install -y python3 python3-pip
            ;;
        *)
            warn "Pulei a instalação automática de dependências de sistema (gerenciador não suportado)."
            ;;
    esac
}

if ! command -v python3 >/dev/null 2>&1; then
    install_system_deps
else
    ok "python3 já está instalado ($(python3 --version 2>&1))."
    if ! python3 -m pip --version >/dev/null 2>&1; then
        install_system_deps
    fi
fi

if ! command -v python3 >/dev/null 2>&1; then
    err "python3 não pôde ser instalado automaticamente. Instale manualmente e rode este script novamente."
    exit 1
fi

# ---------------------------------------------------------------------------
# 3. Copiar código-fonte para o diretório de instalação do usuário
# ---------------------------------------------------------------------------
log "Instalando o Investigador em: $CODE_DIR"
mkdir -p "$CODE_DIR" "$DATA_DIR"
rm -rf "$CODE_DIR/app"
cp -r "$SCRIPT_DIR/app" "$CODE_DIR/app"
cp "$SCRIPT_DIR/requirements.txt" "$CODE_DIR/requirements.txt"
[ -f "$SCRIPT_DIR/VERSION" ] && cp "$SCRIPT_DIR/VERSION" "$CODE_DIR/VERSION" || true
ok "Código copiado."

# ---------------------------------------------------------------------------
# 4. Instalar dependências Python — SEM venv manual.
#    Tenta pip --user primeiro; em distros com PEP 668 (externally-managed),
#    cai automaticamente para --break-system-packages, tudo de forma
#    transparente para quem está instalando.
# ---------------------------------------------------------------------------
PIP_CMD="python3 -m pip"

log "Instalando dependências Python (isso pode levar alguns minutos)..."
set +e
$PIP_CMD install --user --upgrade pip >/dev/null 2>&1
INSTALL_OUTPUT=$($PIP_CMD install --user -r "$CODE_DIR/requirements.txt" 2>&1)
INSTALL_STATUS=$?
set -e

if [ $INSTALL_STATUS -ne 0 ]; then
    if echo "$INSTALL_OUTPUT" | grep -qi "externally-managed-environment"; then
        warn "Ambiente Python gerenciado pela distro detectado — usando --break-system-packages (padrão em Arch/Debian recentes)."
        python3 -m pip install --user --break-system-packages -r "$CODE_DIR/requirements.txt"
    else
        err "Falha ao instalar dependências Python:"
        echo "$INSTALL_OUTPUT" >&2
        exit 1
    fi
fi
ok "Dependências Python instaladas."

# ---------------------------------------------------------------------------
# 5. Garantir que a base de dorks existe (gera se necessário)
# ---------------------------------------------------------------------------
if [ ! -f "$CODE_DIR/app/data/dorks/_manifest.json" ]; then
    log "Gerando base de dorks..."
    (cd "$CODE_DIR" && python3 app/scripts/generate_dorks.py)
fi
ok "Base de dorks pronta."

# ---------------------------------------------------------------------------
# 5.5. Docker + SearXNG — motor de busca próprio, grátis e ilimitado
#
#    Isso implementa a verificação de dorks sem depender de nenhuma API
#    paga nem do bloqueio automático do DuckDuckGo. Se o Docker não puder
#    ser instalado/rodado neste ambiente (ex.: Termux — Android não roda
#    contêineres Linux, isso é uma limitação do sistema, não do instalador),
#    o Investigador continua funcionando normalmente com o provedor padrão
#    (DuckDuckGo) — isso NUNCA impede a aplicação de funcionar.
# ---------------------------------------------------------------------------
SEARXNG_CONTAINER="investigador-searxng"
SEARXNG_DIR="$HOME/.local/share/investigador/searxng"
SEARXNG_PORT=8080
SEARXNG_READY=false

if $IS_TERMUX; then
    warn "Termux não roda Docker (o Android não expõe os recursos de kernel necessários para contêineres Linux)."
    warn "A verificação de dorks vai usar o provedor padrão (DuckDuckGo). Se você tiver uma instância SearXNG"
    warn "em outra máquina/rede, pode apontar para ela manualmente em Configurações → SearXNG."
else
    log "Configurando SearXNG via Docker (motor de busca próprio, grátis e ilimitado)..."

    install_docker() {
        case "$PKG_MANAGER" in
            pacman)
                log "Instalando Docker via pacman (pode pedir sua senha sudo)..."
                sudo pacman -S --needed --noconfirm docker || return 1
                sudo systemctl enable --now docker 2>/dev/null || true
                ;;
            apt|apt-get)
                log "Instalando Docker via apt (pode pedir sua senha sudo)..."
                sudo "$PKG_MANAGER" install -y docker.io || return 1
                sudo systemctl enable --now docker 2>/dev/null || true
                ;;
            *)
                return 1
                ;;
        esac
        # Deixa o usuário atual usar 'docker' sem sudo daqui pra frente
        # (só tem efeito em sessões NOVAS de terminal — nesta mesma
        # instalação ainda usamos 'sudo docker' como fallback abaixo).
        sudo usermod -aG docker "$USER" 2>/dev/null || true
        return 0
    }

    if ! command -v docker >/dev/null 2>&1; then
        install_docker || warn "Não consegui instalar o Docker automaticamente nesta distro. Instale manualmente (https://docs.docker.com/engine/install/) e rode ./install.sh de novo para habilitar o SearXNG."
    else
        ok "Docker já está instalado ($(docker --version 2>/dev/null))."
    fi

    # Descobre se dá pra rodar 'docker' sem sudo (grupo docker só vale em
    # sessão nova) — usa sudo como fallback só durante esta instalação.
    DOCKER_CMD="docker"
    if command -v docker >/dev/null 2>&1 && ! docker info >/dev/null 2>&1; then
        if sudo docker info >/dev/null 2>&1; then
            DOCKER_CMD="sudo docker"
            warn "Usando 'sudo docker' nesta instalação. Depois de abrir um NOVO terminal, 'docker' deve funcionar sem sudo para o seu usuário."
        fi
    fi

    if command -v docker >/dev/null 2>&1 && $DOCKER_CMD info >/dev/null 2>&1; then
        mkdir -p "$SEARXNG_DIR"

        log "Baixando a imagem do SearXNG (pode demorar na primeira vez)..."
        if $DOCKER_CMD pull searxng/searxng:latest >/dev/null 2>&1; then
            # Primeira execução: deixa o container gerar o settings.yml padrão.
            if [ ! -f "$SEARXNG_DIR/settings.yml" ]; then
                log "Gerando configuração inicial do SearXNG..."
                $DOCKER_CMD run -d --name "$SEARXNG_CONTAINER" -p "$SEARXNG_PORT:8080" \
                    -v "$SEARXNG_DIR:/etc/searxng" searxng/searxng:latest >/dev/null 2>&1 || true
                # espera o container gerar o arquivo de configuração
                for i in $(seq 1 15); do
                    [ -f "$SEARXNG_DIR/settings.yml" ] && break
                    sleep 1
                done
                $DOCKER_CMD stop "$SEARXNG_CONTAINER" >/dev/null 2>&1 || true
            fi

            # O container do SearXNG roda internamente com um usuário próprio
            # (não o seu usuário do host) — o settings.yml que ele gera no
            # volume montado fica com o DONO desse usuário interno, não o
            # seu. Sem corrigir isso, nem o instalador nem você conseguem
            # editar o arquivo depois. Isso não tem relação com rodar como
            # root ou não — é assim que bind mounts do Docker funcionam.
            if [ -f "$SEARXNG_DIR/settings.yml" ] && [ ! -w "$SEARXNG_DIR/settings.yml" ]; then
                log "Ajustando permissões do arquivo de configuração do SearXNG..."
                sudo chown -R "$(id -u):$(id -g)" "$SEARXNG_DIR" 2>/dev/null \
                    || chown -R "$(id -u):$(id -g)" "$SEARXNG_DIR" 2>/dev/null \
                    || warn "Não consegui ajustar o dono de $SEARXNG_DIR — a próxima etapa pode falhar (não é um problema grave, o Investigador ainda vai funcionar com o provedor padrão)."
            fi

            # Habilita a saída em JSON — desativada por padrão por segurança
            # em instâncias públicas, mas necessária para o Investigador
            # consultar programaticamente a SUA PRÓPRIA instância local.
            # Isso NUNCA deve derrubar o resto da instalação se falhar por
            # qualquer motivo (permissão, formato inesperado do arquivo...).
            if [ -f "$SEARXNG_DIR/settings.yml" ] && [ -w "$SEARXNG_DIR/settings.yml" ] && ! grep -q "\- json" "$SEARXNG_DIR/settings.yml"; then
                if python3 - "$SEARXNG_DIR/settings.yml" << 'PYEOF'
import re, sys
path = sys.argv[1]
content = open(path, encoding="utf-8").read()
if re.search(r"formats:\s*\n(\s*-\s*\w+\s*\n)*", content):
    content = re.sub(
        r"(formats:\s*\n(?:\s*-\s*\w+\s*\n)*)",
        lambda m: m.group(1) if "- json" in m.group(1) else m.group(1) + "    - json\n",
        content, count=1,
    )
else:
    content += "\nsearch:\n  formats:\n    - html\n    - json\n"
open(path, "w", encoding="utf-8").write(content)
PYEOF
                then
                    ok "JSON habilitado na configuração do SearXNG."
                else
                    warn "Não consegui habilitar o formato JSON automaticamente no settings.yml do SearXNG."
                    warn "O container vai subir mesmo assim, mas a verificação de dorks vai falhar até você habilitar"
                    warn "'formats: [html, json]' manualmente em: $SEARXNG_DIR/settings.yml"
                fi
            elif [ -f "$SEARXNG_DIR/settings.yml" ] && [ ! -w "$SEARXNG_DIR/settings.yml" ]; then
                warn "Não consegui editar $SEARXNG_DIR/settings.yml (permissão). Habilite 'formats: [html, json]' manualmente,"
                warn "ou rode: sudo chown -R \$(id -u):\$(id -g) $SEARXNG_DIR   e execute ./install.sh de novo."
            fi

            # Sobe o container definitivo (recriando se preciso, para
            # aplicar a config atualizada).
            $DOCKER_CMD rm -f "$SEARXNG_CONTAINER" >/dev/null 2>&1 || true
            $DOCKER_CMD run -d --name "$SEARXNG_CONTAINER" -p "$SEARXNG_PORT:8080" \
                --restart unless-stopped \
                -v "$SEARXNG_DIR:/etc/searxng" searxng/searxng:latest >/dev/null 2>&1

            log "Aguardando o SearXNG responder..."
            for i in $(seq 1 20); do
                if curl -s -o /dev/null "http://127.0.0.1:$SEARXNG_PORT" 2>/dev/null; then
                    SEARXNG_READY=true
                    break
                fi
                sleep 1
            done

            if $SEARXNG_READY; then
                ok "SearXNG rodando em http://127.0.0.1:$SEARXNG_PORT (container '$SEARXNG_CONTAINER')."
            else
                warn "O container do SearXNG subiu mas ainda não respondeu a tempo. Ele deve ficar pronto em"
                warn "alguns segundos — o Investigador vai tentar de novo sozinho a cada inicialização."
            fi
        else
            warn "Não consegui baixar a imagem do SearXNG (sem internet agora? registry bloqueado?). Pulando —"
            warn "o Investigador vai usar o provedor padrão (DuckDuckGo) até você rodar ./install.sh de novo."
        fi
    else
        warn "Docker não está acessível (não instalado, ou o daemon não está rodando, ou falta permissão)."
        warn "A verificação de dorks vai usar o provedor padrão (DuckDuckGo) por enquanto."
    fi
fi
ok "Etapa do SearXNG concluída."

# ---------------------------------------------------------------------------
# 6. Criar o comando `investigador` no PATH
# ---------------------------------------------------------------------------
if $IS_TERMUX; then
    BIN_DIR="${PREFIX:-/data/data/com.termux/files/usr}/bin"
else
    BIN_DIR="$HOME/.local/bin"
    mkdir -p "$BIN_DIR"
fi

LAUNCHER="$BIN_DIR/investigador"
cat > "$LAUNCHER" <<EOF
#!/usr/bin/env bash
# Launcher gerado automaticamente pelo instalador do Investigador.
export INVESTIGADOR_DATA_DIR="$DATA_DIR"
cd "$CODE_DIR" || exit 1

# --- SearXNG (Docker) inicia junto, sempre, automaticamente -----------------
# Isso roda em TODA execução do 'investigador' — não é um passo opcional.
# Se o Docker não estiver disponível por qualquer motivo, isso só avisa e
# segue em frente: nunca impede o resto da aplicação (Dork Manager, Person
# OSINT, Histórico, Modo Manual...) de funcionar normalmente.
SEARXNG_CONTAINER="$SEARXNG_CONTAINER"
if command -v docker >/dev/null 2>&1; then
    if docker info >/dev/null 2>&1; then
        if docker ps -aq -f "name=^\${SEARXNG_CONTAINER}\$" | grep -q .; then
            if ! docker ps -q -f "name=^\${SEARXNG_CONTAINER}\$" | grep -q .; then
                echo "[investigador] Iniciando SearXNG (Docker)..."
                docker start "\$SEARXNG_CONTAINER" >/dev/null 2>&1 \\
                    && echo "[investigador] SearXNG pronto em http://127.0.0.1:$SEARXNG_PORT" \\
                    || echo "[investigador] Aviso: não consegui iniciar o container do SearXNG — seguindo sem ele."
            fi
        fi
    else
        echo "[investigador] Aviso: Docker instalado mas o daemon não respondeu — SearXNG não vai iniciar agora."
    fi
fi

exec python3 -m app.run "\$@"
EOF
chmod +x "$LAUNCHER"
ok "Comando 'investigador' instalado em: $LAUNCHER"

# ---------------------------------------------------------------------------
# 6.5. Se o SearXNG ficou pronto, ele vira o provedor padrão de verificação
#      (deixa de depender do DuckDuckGo/bloqueio por padrão a partir de agora)
# ---------------------------------------------------------------------------
if [ "${SEARXNG_READY:-false}" = "true" ]; then
    (cd "$CODE_DIR" && INVESTIGADOR_DATA_DIR="$DATA_DIR" python3 -c "
import sys
sys.path.insert(0, '.')
from app import config
config.update_settings({'search_provider': 'searxng', 'searxng_url': 'http://127.0.0.1:$SEARXNG_PORT'})
print('[investigador] Provedor padrão de verificação definido como SearXNG.')
" 2>/dev/null) || warn "Não consegui gravar o SearXNG como provedor padrão automaticamente — configure manualmente em Configurações."
fi

# ---------------------------------------------------------------------------
# 7. Verificar PATH
# ---------------------------------------------------------------------------
if ! $IS_TERMUX; then
    case ":$PATH:" in
        *":$BIN_DIR:"*) ;;
        *)
            warn "$BIN_DIR ainda não está no seu PATH."
            SHELL_RC="$HOME/.bashrc"
            [ -n "${ZSH_VERSION:-}" ] && SHELL_RC="$HOME/.zshrc"
            echo "export PATH=\"\$PATH:$BIN_DIR\"" >> "$SHELL_RC"
            warn "Adicionei 'export PATH=\"\$PATH:$BIN_DIR\"' em $SHELL_RC."
            warn "Rode: source $SHELL_RC   (ou abra um novo terminal) antes de usar o comando 'investigador'."
            ;;
    esac
fi

echo ""
ok "Instalação concluída!"
echo -e "${BOLD}Para iniciar o Investigador, rode:${RESET}"
echo -e "  ${CYAN}investigador${RESET}"
echo ""
echo -e "${DIM}Dados salvos em: $DATA_DIR${RESET}"
echo -e "${DIM}Código instalado em: $CODE_DIR${RESET}"
