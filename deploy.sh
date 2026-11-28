#!/usr/bin/env bash
# ==============================================================================
# Autonomous Security Auditing Bot - Single-file Production Deploy
#
# Usage:
#   ./deploy.sh [command] [options]
#
# Commands:
#   deploy   (default) preflight, setup, build, start, health check
#   update   git pull, rebuild, restart, health check
#   status   show container status and health
#   logs     tail logs: ./deploy.sh logs [service]
#   restart  restart all services (or one: ./deploy.sh restart [service])
#   backup   dump PostgreSQL into ./backups/
#   down     stop the stack (data volumes are kept)
#
# Options (for deploy/update):
#   --prod               use docker-compose.prod.yml (pull GHCR image + universal network)
#   --domain HOST        set AGENT_CORE_HOST and N8N_HOST (domain or VPS IP)
#   --email ADDRESS      set TRAEFIK_ACME_EMAIL for Let's Encrypt
#   --with-ollama        also start the local Ollama LLM service
#   --skip-docker-install  do not try to install Docker
#   --skip-firewall      do not configure UFW
#   --allow-insecure     continue even if .env still has placeholder secrets
#
# Run from the repository root on the target server (Ubuntu/Debian).
# ==============================================================================
set -Eeuo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

# ---------- output helpers (plain text, no emoji) ----------
if [ -t 1 ]; then
    C_RED=$'\033[0;31m'; C_GREEN=$'\033[0;32m'; C_YELLOW=$'\033[1;33m'
    C_BLUE=$'\033[0;34m'; C_NC=$'\033[0m'
else
    C_RED=""; C_GREEN=""; C_YELLOW=""; C_BLUE=""; C_NC=""
fi
info() { echo "${C_BLUE}[INFO]${C_NC} $*"; }
ok()   { echo "${C_GREEN}[ OK ]${C_NC} $*"; }
warn() { echo "${C_YELLOW}[WARN]${C_NC} $*"; }
err()  { echo "${C_RED}[FAIL]${C_NC} $*" >&2; }
die()  { err "$*"; exit 1; }

trap 'err "Deploy aborted at line $LINENO. Inspect output above."' ERR

# ---------- argument parsing ----------
COMMAND="deploy"
if [ $# -gt 0 ] && [[ "$1" != --* ]]; then
    COMMAND="$1"; shift
fi

DOMAIN=""
ACME_EMAIL=""
PROD_MODE=false
WITH_OLLAMA=false
SKIP_DOCKER_INSTALL=false
SKIP_FIREWALL=false
ALLOW_INSECURE=false
EXTRA_ARGS=()

while [ $# -gt 0 ]; do
    case "$1" in
        --prod)                PROD_MODE=true; shift ;;
        --domain)              DOMAIN="${2:-}"; shift 2 ;;
        --email)               ACME_EMAIL="${2:-}"; shift 2 ;;
        --with-ollama)         WITH_OLLAMA=true; shift ;;
        --skip-docker-install) SKIP_DOCKER_INSTALL=true; shift ;;
        --skip-firewall)       SKIP_FIREWALL=true; shift ;;
        --allow-insecure)      ALLOW_INSECURE=true; shift ;;
        -h|--help)             sed -n '2,29p' "$0"; exit 0 ;;
        *)                     EXTRA_ARGS+=("$1"); shift ;;
    esac
done

ENV_FILE=".env"
OVERRIDE_FILE="docker-compose.prod.override.yml"
AGENT_CONTAINER="security-agent-core"

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
    command -v sudo >/dev/null 2>&1 && SUDO="sudo"
fi

# ---------- .env helpers ----------
env_get() {
    # env_get KEY -> last value of KEY in .env (empty if unset)
    grep -E "^${1}=" "$ENV_FILE" 2>/dev/null | tail -n1 | cut -d= -f2- || true
}

env_set() {
    # env_set KEY VALUE -> replace every KEY= line, or append (safe for '&', '\', '|' in VALUE).
    local key="$1" value="$2"
    if grep -qE "^${key}=" "$ENV_FILE"; then
        local tmp_file
        tmp_file="$(mktemp)"
        awk -v k="$key" -v v="$value" '
            index($0, k "=") == 1 { print k "=" v; next }
            { print }
        ' "$ENV_FILE" > "$tmp_file"
        mv "$tmp_file" "$ENV_FILE"
        chmod 600 "$ENV_FILE" 2>/dev/null || true
    else
        printf '%s=%s\n' "$key" "$value" >> "$ENV_FILE"
    fi
}

gen_secret() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex 24
    else
        head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'
    fi
}

# ---------- docker / compose ----------
COMPOSE=""

install_docker() {
    [ "$SKIP_DOCKER_INSTALL" = true ] && die "Docker is not installed and --skip-docker-install was given."
    info "Docker not found. Installing Docker Engine..."
    [ -r /etc/os-release ] || die "Cannot detect OS. Install Docker manually."
    # shellcheck disable=SC1091
    . /etc/os-release
    local distro="$ID"
    case "$distro" in ubuntu|debian) ;; *) die "Automatic Docker install supports Ubuntu/Debian only (found: $distro)." ;; esac

    $SUDO apt-get update -y
    $SUDO apt-get install -y curl ca-certificates gnupg
    $SUDO install -m 0755 -d /etc/apt/keyrings
    curl -fsSL "https://download.docker.com/linux/${distro}/gpg" | $SUDO gpg --dearmor --yes -o /etc/apt/keyrings/docker.gpg
    $SUDO chmod a+r /etc/apt/keyrings/docker.gpg
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/${distro} ${VERSION_CODENAME} stable" \
        | $SUDO tee /etc/apt/sources.list.d/docker.list >/dev/null
    $SUDO apt-get update -y
    $SUDO apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
    $SUDO systemctl enable --now docker
    ok "Docker installed."
}

ensure_docker() {
    command -v docker >/dev/null 2>&1 || install_docker

    if ! docker info >/dev/null 2>&1; then
        if $SUDO docker info >/dev/null 2>&1; then
            warn "Current user cannot access Docker; commands will run through sudo."
            docker() { $SUDO docker "$@"; }
            export -f docker 2>/dev/null || true
        else
            $SUDO systemctl start docker 2>/dev/null || true
            docker info >/dev/null 2>&1 || $SUDO docker info >/dev/null 2>&1 || die "Docker daemon is not running."
        fi
    fi

    if docker compose version >/dev/null 2>&1; then
        COMPOSE="docker compose"
    elif command -v docker-compose >/dev/null 2>&1; then
        COMPOSE="docker-compose"
    else
        die "Docker Compose not found. Install docker-compose-plugin."
    fi
    ok "Docker ready (compose: ${COMPOSE})."
}

compose_files() {
    if [ "$PROD_MODE" = true ]; then
        echo "-f docker-compose.prod.yml"
        return 0
    fi
    local files="-f docker-compose.yml"
    [ -f "$OVERRIDE_FILE" ] && files="$files -f $OVERRIDE_FILE"
    echo "$files"
}

ensure_prod_network_and_ghcr() {
    if ! docker network inspect universal >/dev/null 2>&1; then
        info "Creating external network: universal..."
        docker network create universal >/dev/null
    fi
}

pull_prod_idempotent() {
    local ghcr_user ghcr_pass agent_img
    ghcr_user="$(env_get GHCR_USERNAME)"
    ghcr_pass="$(env_get GHCR_TOKEN)"
    agent_img="$(env_get AGENT_CORE_IMAGE)"
    agent_img="${agent_img:-ghcr.io/setiawanboedy/security-auditing-agent-core:latest}"

    for pair in "postgres:pgvector/pgvector:pg16" "redis:redis:7-alpine"; do
        local svc="${pair%%:*}"
        local img="${pair#*:}"
        if docker image inspect "$img" >/dev/null 2>&1; then
            ok "Image '${svc}' (${img}) already present locally; skipping pull."
        else
            info "Pulling missing base image '${svc}' (${img})..."
            dc pull "$svc"
        fi
    done

    if [ -n "$ghcr_user" ] && [ -n "$ghcr_pass" ]; then
        info "Logging in to ghcr.io as ${ghcr_user}..."
        printf '%s\n' "$ghcr_pass" | docker login ghcr.io -u "$ghcr_user" --password-stdin
    fi

    if docker image inspect "$agent_img" >/dev/null 2>&1 && [ -z "$ghcr_user" ] && [ -z "$ghcr_pass" ] && command -v curl >/dev/null 2>&1 && [[ "$agent_img" == ghcr.io/*/* ]] && [[ "$agent_img" != *@* ]]; then
        local rest="${agent_img#ghcr.io/}"
        local repo="${rest%%:*}"
        local tag="latest"
        [[ "$rest" == *:* ]] && tag="${rest##*:}"
        local token remote_digest local_digests
        token="$(curl -fsSL --max-time 8 "https://ghcr.io/token?scope=repository:${repo}:pull" 2>/dev/null | sed -n 's/.*"token":"\([^"]*\)".*/\1/p' || true)"
        if [ -n "$token" ]; then
            remote_digest="$(curl -fsSI --max-time 8 -H "Authorization: Bearer ${token}" -H "Accept: application/vnd.oci.image.index.v1+json,application/vnd.docker.distribution.manifest.list.v2+json,application/vnd.docker.distribution.manifest.v2+json" "https://ghcr.io/v2/${repo}/manifests/${tag}" 2>/dev/null | tr -d '\r' | awk -F': ' 'tolower($1)=="docker-content-digest"{print $2}' | tail -n 1 || true)"
            local_digests="$(docker image inspect --format '{{range .RepoDigests}}{{.}}{{"\n"}}{{end}}' "$agent_img" 2>/dev/null || true)"
            if [ -n "$remote_digest" ] && printf '%s\n' "$local_digests" | grep -Fq "@${remote_digest}"; then
                ok "Image '${AGENT_CONTAINER}' is already up-to-date (${remote_digest:0:19}...); skipping pull."
                return 0
            fi
        fi
    fi

    info "Pulling '${AGENT_CONTAINER}' (${agent_img})..."
    dc pull "$AGENT_CONTAINER"
}

dc() {
    local profile=""
    [ "$WITH_OLLAMA" = true ] && profile="--profile ollama"
    # shellcheck disable=SC2046,SC2086
    $COMPOSE $(compose_files) $profile "$@"
}

# ---------- steps ----------
prepare_env() {
    if [ ! -f "$ENV_FILE" ]; then
        [ -f .env.example ] || die ".env.example not found; cannot create ${ENV_FILE}."
        info "Creating ${ENV_FILE} from .env.example with generated secrets..."
        cp .env.example "$ENV_FILE"
        chmod 600 "$ENV_FILE"

        local pg_pass n8n_pass n8n_key litellm_key dash_token cb_secret tg_wh_secret
        pg_pass="$(gen_secret)"; n8n_pass="$(gen_secret)"
        n8n_key="$(gen_secret)"; litellm_key="sk-$(gen_secret)"
        dash_token="$(gen_secret)"; cb_secret="$(gen_secret)"; tg_wh_secret="$(gen_secret)"

        env_set POSTGRES_PASSWORD "$pg_pass"
        env_set POSTGRES_URL "postgresql://$(env_get POSTGRES_USER):${pg_pass}@postgres:5432/$(env_get POSTGRES_DB)"
        env_set N8N_BASIC_AUTH_PASSWORD "$n8n_pass"
        env_set N8N_ENCRYPTION_KEY "$n8n_key"
        env_set LITELLM_MASTER_KEY "$litellm_key"
        env_set DASHBOARD_AUTH_TOKEN "$dash_token"
        env_set N8N_CALLBACK_SECRET "$cb_secret"
        env_set TELEGRAM_WEBHOOK_SECRET "$tg_wh_secret"
        env_set ENABLE_WEB_TERMINAL "false"
        ok "Generated database, n8n, LiteLLM, Dashboard auth and webhook secrets (Web Terminal disabled by default)."
        warn "Read generated DASHBOARD_AUTH_TOKEN and N8N_BASIC_AUTH_PASSWORD from ${ENV_FILE}."
    else
        chmod 600 "$ENV_FILE" 2>/dev/null || true
        ok "Using existing ${ENV_FILE}."
    fi

    if [ -n "$DOMAIN" ]; then
        env_set AGENT_CORE_HOST "$DOMAIN"
        env_set GITHUB_OAUTH_REDIRECT_URI "https://${DOMAIN}/api/github/oauth/callback"
        if [[ "$DOMAIN" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            # Traefik routes by Host; two routers cannot share one IP host, so n8n stays private.
            env_set N8N_HOST "localhost"
            warn "Domain is an IP: n8n is not exposed publicly. Reach it via: ssh -L 5678:127.0.0.1:5678 <user>@${DOMAIN}"
        else
            env_set N8N_HOST "n8n.${DOMAIN}"
            info "n8n will be served at n8n.${DOMAIN} (create a DNS record for it)."
        fi
        info "Agent host set to ${DOMAIN}."
    fi
    [ -n "$ACME_EMAIL" ] && env_set TRAEFIK_ACME_EMAIL "$ACME_EMAIL"
    return 0
}

validate_env() {
    local problems=0 key val

    for key in POSTGRES_PASSWORD N8N_BASIC_AUTH_PASSWORD N8N_ENCRYPTION_KEY LITELLM_MASTER_KEY DASHBOARD_AUTH_TOKEN; do
        val="$(env_get "$key")"
        case "$val" in
            ""|change_this_secure_password|change_n8n_password|generate_random_key_here|sk-litellm-master-key-here)
                err "${key} is empty or still a placeholder in ${ENV_FILE}."
                problems=$((problems + 1)) ;;
        esac
    done

    if [ "$(env_get ENABLE_WEB_TERMINAL)" = "true" ]; then
        warn "ENABLE_WEB_TERMINAL=true in production exposes an interactive container shell. Set ENABLE_WEB_TERMINAL=false unless needed."
    fi

    for key in AGENT_CORE_HOST; do
        val="$(env_get "$key")"
        if [ -z "$val" ] || [ "$val" = "localhost" ]; then
            warn "${key} is '${val:-unset}'. Use --domain <domain-or-vps-ip> for a reachable production host."
        fi
    done

    if [ -z "$(env_get TELEGRAM_BOT_TOKEN)" ] || [ -z "$(env_get TELEGRAM_CHAT_ID)" ]; then
        warn "TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID not set: approval and report notifications will not be delivered."
    fi
    if [ -z "$(env_get GITHUB_TOKEN)" ] && [ -z "$(env_get GITHUB_CLIENT_ID)" ]; then
        warn "No GITHUB_TOKEN or GITHUB_CLIENT_ID set: repository access and PR creation will not work until GitHub is connected."
    fi

    local provider
    provider="$(env_get LLM_PROVIDER)"
    if [ "$provider" = "litellm" ] && \
       [ -z "$(env_get ANTHROPIC_API_KEY)$(env_get OPENAI_API_KEY)$(env_get GEMINI_API_KEY)" ] && \
       [ "$WITH_OLLAMA" != true ]; then
        warn "LLM_PROVIDER=litellm but no cloud API key is set and Ollama is not enabled (--with-ollama)."
    fi
    if [ "$provider" = "agy" ]; then
        warn "LLM_PROVIDER=agy needs an authenticated Antigravity session in ./.gemini-session on this server."
    fi

    if [ "$problems" -gt 0 ]; then
        if [ "$ALLOW_INSECURE" = true ]; then
            warn "Continuing with ${problems} insecure value(s) because --allow-insecure was given."
        else
            die "Fix the ${problems} problem(s) in ${ENV_FILE} (or pass --allow-insecure), then re-run."
        fi
    fi
    ok "Environment validated."
}

prepare_dirs() {
    info "Preparing persistent directories..."
    mkdir -p workspace n8n_data letsencrypt .gemini-session/keyrings ollamadata backups
    chmod 755 workspace
    touch letsencrypt/acme.json
    chmod 600 letsencrypt/acme.json
    ok "Directories ready."
}

write_prod_override() {
    # Bind internal admin ports to loopback so Docker does not expose them to the internet
    # (Docker-published ports bypass UFW). Needs Compose >= 2.24 for the !override tag.
    local ver major minor
    ver="$($COMPOSE version --short 2>/dev/null | sed 's/^v//')"
    major="${ver%%.*}"; minor="$(echo "$ver" | cut -d. -f2)"
    if [[ "$major" =~ ^[0-9]+$ ]] && [[ "$minor" =~ ^[0-9]+$ ]] && { [ "$major" -gt 2 ] || { [ "$major" -eq 2 ] && [ "$minor" -ge 24 ]; }; }; then
        cat > "$OVERRIDE_FILE" <<'EOF'
# Generated by deploy.sh. Do not commit; remove the file to restore default ports.
services:
  security-agent-core:
    ports: !override
      - "127.0.0.1:8000:8000"
  n8n:
    ports: !override
      - "127.0.0.1:5678:5678"
  ollama:
    ports: !override
      - "127.0.0.1:11434:11434"
EOF
        ok "Wrote ${OVERRIDE_FILE}: ports 8000, 5678, 11434 bound to 127.0.0.1 (public access only via Traefik 80/443)."
    else
        rm -f "$OVERRIDE_FILE"
        warn "Compose '${ver:-unknown}' is older than 2.24: ports 8000/5678 stay published on all interfaces."
        warn "Restrict them at the cloud firewall level or upgrade docker-compose-plugin."
    fi
}

configure_firewall() {
    [ "$SKIP_FIREWALL" = true ] && { info "Skipping firewall (--skip-firewall)."; return 0; }
    if ! command -v ufw >/dev/null 2>&1; then
        warn "ufw not installed; skipping firewall. Ensure only 22, 80, 443 are reachable."
        return 0
    fi
    info "Configuring UFW (22, 80, 443)..."
    $SUDO ufw allow 22/tcp >/dev/null
    $SUDO ufw allow 80/tcp >/dev/null
    $SUDO ufw allow 443/tcp >/dev/null
    $SUDO ufw --force enable >/dev/null || true
    ok "Firewall configured."
}

wait_healthy() {
    info "Waiting for ${AGENT_CONTAINER} health endpoint..."
    local i
    for i in $(seq 1 45); do
        if docker exec "$AGENT_CONTAINER" curl -fsS http://localhost:8000/health 2>/dev/null | grep -q '"healthy"'; then
            ok "Agent core is healthy."
            return 0
        fi
        sleep 2
    done
    err "Agent core did not become healthy in time. Last logs:"
    dc logs --tail 40 security-agent-core || true
    return 1
}

print_summary() {
    local host
    host="$(env_get AGENT_CORE_HOST)"; host="${host:-localhost}"
    echo
    echo "=================================================================="
    echo " Deployment complete"
    echo "=================================================================="
    echo " Dashboard : https://${host}/"
    echo " Terminal  : https://${host}/terminal"
    local n8n_host
    n8n_host="$(env_get N8N_HOST)"
    if [ -z "$n8n_host" ] || [ "$n8n_host" = "localhost" ] || [ "$n8n_host" = "$host" ]; then
        echo " n8n       : private, use ssh -L 5678:127.0.0.1:5678 (user: $(env_get N8N_BASIC_AUTH_USER))"
    else
        echo " n8n       : https://${n8n_host}/ (user: $(env_get N8N_BASIC_AUTH_USER))"
    fi
    echo " Local     : http://127.0.0.1:8000/ (from this server only, if override active)"
    echo
    echo " Logs      : ./deploy.sh logs security-agent-core"
    echo " Status    : ./deploy.sh status"
    echo " Update    : ./deploy.sh update"
    echo " Backup    : ./deploy.sh backup"
    echo "=================================================================="
}

# ---------- commands ----------
cmd_deploy() {
    ensure_docker
    prepare_env
    validate_env
    prepare_dirs
    if [ "$PROD_MODE" = true ]; then
        ensure_prod_network_and_ghcr
        pull_prod_idempotent
        info "Syncing production stack..."
        dc up -d --remove-orphans
    else
        write_prod_override
        configure_firewall
        info "Building and starting services..."
        dc up -d --build --remove-orphans
    fi
    wait_healthy
    dc ps
    print_summary
}

cmd_update() {
    ensure_docker
    [ -f "$ENV_FILE" ] || die "${ENV_FILE} not found. Run ./deploy.sh first."
    if [ -d .git ]; then
        info "Pulling latest code..."
        git pull --ff-only
    else
        warn "Not a git checkout; skipping git pull."
    fi
    validate_env
    prepare_dirs
    if [ "$PROD_MODE" = true ]; then
        ensure_prod_network_and_ghcr
        pull_prod_idempotent
        info "Syncing production stack..."
        dc up -d --remove-orphans
    else
        write_prod_override
        info "Rebuilding and restarting services..."
        dc up -d --build --remove-orphans
    fi
    wait_healthy
    docker image prune -f >/dev/null 2>&1 || true
    dc ps
    ok "Update complete."
}

cmd_status() {
    ensure_docker
    dc ps
    if docker exec "$AGENT_CONTAINER" curl -fsS http://localhost:8000/health 2>/dev/null; then
        echo; ok "Agent core responds."
    else
        echo; warn "Agent core health endpoint is not responding."
    fi
}

cmd_logs() {
    ensure_docker
    dc logs -f --tail 100 "${EXTRA_ARGS[@]}"
}

cmd_restart() {
    ensure_docker
    dc restart "${EXTRA_ARGS[@]}"
    wait_healthy
}

cmd_backup() {
    ensure_docker
    [ -f "$ENV_FILE" ] || die "${ENV_FILE} not found."
    mkdir -p backups
    local file="backups/postgres-$(date +%Y%m%d-%H%M%S).sql.gz"
    info "Dumping PostgreSQL to ${file}..."
    dc exec -T postgres pg_dump -U "$(env_get POSTGRES_USER)" "$(env_get POSTGRES_DB)" | gzip > "$file"
    ok "Backup written: ${file} ($(du -h "$file" | cut -f1))"
}

cmd_down() {
    ensure_docker
    dc down
    ok "Stack stopped. Data volumes are kept."
}

case "$COMMAND" in
    deploy)  cmd_deploy ;;
    update)  cmd_update ;;
    status)  cmd_status ;;
    logs)    cmd_logs ;;
    restart) cmd_restart ;;
    backup)  cmd_backup ;;
    down)    cmd_down ;;
    help)    sed -n '2,29p' "$0" ;;
    *)       die "Unknown command '${COMMAND}'. Use: deploy | update | status | logs | restart | backup | down" ;;
esac
