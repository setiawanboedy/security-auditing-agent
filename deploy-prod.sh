#!/usr/bin/env bash
# ==============================================================================
# Security Auditing Bot - Production Setup & Update Deployment Script
# Otomatis setup network universal, cloudflared tunnel, pull image GHCR,
# dan deploy stack produksi tanpa build ulang di VPS.
#
# Usage:
#   ./deploy-prod.sh [--with-n8n] [--with-litellm] [--with-ollama] [--pull-all] [--no-pull] [--allow-insecure]
# ==============================================================================

set -euo pipefail

# Warna output terminal
if [ -t 1 ]; then
  RED='\033[0;31m'
  GREEN='\033[0;32m'
  YELLOW='\033[1;33m'
  BLUE='\033[0;34m'
  CYAN='\033[0;36m'
  BOLD='\033[1m'
  NC='\033[0m'
else
  RED='' GREEN='' YELLOW='' BLUE='' CYAN='' BOLD='' NC=''
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

COMPOSE_FILE="docker-compose.prod.yml"
ENV_FILE=".env"
NETWORK_UNIVERSAL="universal"
NETWORK_TUNNEL="tunnel-net"
CLOUDFLARED_CONTAINER="cloudflared-tunnel"
AGENT_CONTAINER="security-agent-core"
DEFAULT_AGENT_IMAGE="ghcr.io/setiawanboedy/security-auditing-agent-core:latest"

WITH_N8N=false
WITH_LITELLM=false
WITH_OLLAMA=false
PULL_ALL=false
NO_PULL=false
ALLOW_INSECURE=false

while [ $# -gt 0 ]; do
  case "$1" in
    --with-n8n)       WITH_N8N=true; shift ;;
    --with-litellm)   WITH_LITELLM=true; shift ;;
    --with-ollama)    WITH_OLLAMA=true; shift ;;
    --pull-all)       PULL_ALL=true; shift ;;
    --no-pull)        NO_PULL=true; shift ;;
    --allow-insecure) ALLOW_INSECURE=true; shift ;;
    -h|--help)        sed -n '2,10p' "$0"; exit 0 ;;
    *)                echo "Opsi tidak dikenal: $1" >&2; exit 1 ;;
  esac
done

log_info() { echo -e "${BLUE}[INFO]${NC} $1"; }
log_success() { echo -e "${GREEN}[OK]${NC} $1"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }

read_env_var() {
  local key=$1
  local val=""
  if [ -f "$ENV_FILE" ]; then
    val=$(grep -E "^${key}=" "$ENV_FILE" | tail -n 1 | cut -d '=' -f2- | tr -d ' "\r' || true)
  fi
  printf '%s' "$val"
}

env_set() {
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

compose_cmd() {
  local profile_args=()
  if [ "$WITH_N8N" = true ]; then
    profile_args+=(--profile n8n)
  fi
  if [ "$WITH_LITELLM" = true ]; then
    profile_args+=(--profile litellm)
  fi
  if [ "$WITH_OLLAMA" = true ]; then
    profile_args+=(--profile ollama)
  fi
  COMPOSE_PROJECT_NAME="$COMPOSE_PROJECT" $COMPOSE_CMD -f "$COMPOSE_FILE" --env-file "$ENV_FILE" "${profile_args[@]}" "$@"
}

echo -e "${CYAN}${BOLD}"
echo "================================================================="
echo "   SECURITY AUDITING BOT PRODUCTION DEPLOY & UPDATE SCRIPT"
echo "================================================================="
echo -e "${NC}"

# ------------------------------------------------------------------------------
# 1. Validasi Tools (Docker & Compose)
# ------------------------------------------------------------------------------
log_info "Memeriksa dependensi sistem..."

if ! command -v docker >/dev/null 2>&1; then
  log_error "Docker tidak ditemukan. Pastikan Docker engine aktif di lingkungan ini."
  exit 1
fi

if docker compose version >/dev/null 2>&1; then
  COMPOSE_CMD="docker compose"
elif command -v docker-compose >/dev/null 2>&1; then
  COMPOSE_CMD="docker-compose"
else
  log_error "Docker Compose tidak ditemukan."
  exit 1
fi
log_success "Docker & Docker Compose ($($COMPOSE_CMD version | head -n 1)) siap."

# ------------------------------------------------------------------------------
# 2. Validasi Konfigurasi & Berkas .env
# ------------------------------------------------------------------------------
log_info "Memeriksa berkas konfigurasi .env..."

if [ ! -f "$ENV_FILE" ]; then
  if [ -f ".env.example" ]; then
    log_warn "$ENV_FILE tidak ditemukan. Menyalin template dari .env.example dan membuat secret otomatis..."
    cp .env.example "$ENV_FILE"
    chmod 600 "$ENV_FILE"

    PG_PASS="$(gen_secret)"
    N8N_PASS="$(gen_secret)"
    N8N_KEY="$(gen_secret)"
    LITELLM_KEY="sk-$(gen_secret)"
    DASH_TOKEN="$(gen_secret)"
    CB_SECRET="$(gen_secret)"
    TG_WH_SECRET="$(gen_secret)"

    PG_USER_VAL="$(read_env_var "POSTGRES_USER")"
    PG_DB_VAL="$(read_env_var "POSTGRES_DB")"
    PG_USER_VAL="${PG_USER_VAL:-secbot}"
    PG_DB_VAL="${PG_DB_VAL:-security_bot}"

    env_set POSTGRES_PASSWORD "$PG_PASS"
    env_set POSTGRES_URL "postgresql://${PG_USER_VAL}:${PG_PASS}@postgres:5432/${PG_DB_VAL}"
    env_set N8N_BASIC_AUTH_PASSWORD "$N8N_PASS"
    env_set N8N_ENCRYPTION_KEY "$N8N_KEY"
    env_set LITELLM_MASTER_KEY "$LITELLM_KEY"
    env_set DASHBOARD_AUTH_TOKEN "$DASH_TOKEN"
    env_set N8N_CALLBACK_SECRET "$CB_SECRET"
    env_set TELEGRAM_WEBHOOK_SECRET "$TG_WH_SECRET"
    env_set ENABLE_WEB_TERMINAL "false"
    log_success "Secret database, n8n, LiteLLM, Dashboard auth, dan webhook dibuat otomatis."
    log_warn "Baca DASHBOARD_AUTH_TOKEN & N8N_BASIC_AUTH_PASSWORD di $ENV_FILE lalu isi CLOUDFLARE_TUNNEL_TOKEN / kredensial integrasi."
  else
    log_error "$ENV_FILE tidak ditemukan dan tidak ada .env.example."
    exit 1
  fi
else
  chmod 600 "$ENV_FILE" 2>/dev/null || true
fi

if [ ! -f "$COMPOSE_FILE" ]; then
  log_error "File compose produksi '$COMPOSE_FILE' tidak ditemukan."
  exit 1
fi

SECRET_PROBLEMS=0
for key in POSTGRES_PASSWORD N8N_BASIC_AUTH_PASSWORD N8N_ENCRYPTION_KEY LITELLM_MASTER_KEY DASHBOARD_AUTH_TOKEN; do
  val="$(read_env_var "$key")"
  case "$val" in
    ""|change_this_secure_password|change_n8n_password|generate_random_key_here|sk-litellm-master-key-here)
      log_error "$key masih kosong atau menggunakan nilai placeholder di $ENV_FILE."
      SECRET_PROBLEMS=$((SECRET_PROBLEMS + 1))
      ;;
  esac
done

if [ "$SECRET_PROBLEMS" -gt 0 ]; then
  if [ "$ALLOW_INSECURE" = true ]; then
    log_warn "Melanjutkan meskipun terdapat $SECRET_PROBLEMS secret belum aman (--allow-insecure)."
  else
    log_error "Perbaiki $SECRET_PROBLEMS secret di $ENV_FILE terlebih dahulu (atau jalankan dengan --allow-insecure)."
    exit 1
  fi
fi

COMPOSE_PROJECT=$(read_env_var "COMPOSE_PROJECT_NAME")
COMPOSE_PROJECT=${COMPOSE_PROJECT:-${COMPOSE_PROJECT_NAME:-security-auditing}}

CLOUDFLARE_TOKEN=$(read_env_var "CLOUDFLARE_TUNNEL_TOKEN")
CLOUDFLARE_TOKEN=${CLOUDFLARE_TOKEN:-${CLOUDFLARE_TUNNEL_TOKEN:-}}

AGENT_IMAGE_ENV=$(read_env_var "AGENT_CORE_IMAGE")
AGENT_CORE_IMAGE=${AGENT_IMAGE_ENV:-${AGENT_CORE_IMAGE:-$DEFAULT_AGENT_IMAGE}}

GHCR_USER=$(read_env_var "GHCR_USERNAME")
GHCR_USER=${GHCR_USER:-${GHCR_USERNAME:-}}
GHCR_PASS=$(read_env_var "GHCR_TOKEN")
GHCR_PASS=${GHCR_PASS:-${GHCR_TOKEN:-}}

AGENT_PORT=$(read_env_var "AGENT_CORE_PORT")
AGENT_PORT=${AGENT_PORT:-8000}

AGENT_HOST=$(read_env_var "AGENT_CORE_HOST")
if [ -n "$AGENT_HOST" ] && [ "$AGENT_HOST" != "localhost" ]; then
  PUBLIC_DOMAIN="https://${AGENT_HOST}"
else
  PUBLIC_DOMAIN="(atur AGENT_CORE_HOST di .env & rute Cloudflare Tunnel ke http://security-agent-core:8000)"
fi

LLM_PROVIDER_VAL=$(read_env_var "LLM_PROVIDER")
LLM_PROVIDER_VAL=${LLM_PROVIDER_VAL:-litellm}
if [ "$LLM_PROVIDER_VAL" = "litellm" ]; then
  WITH_LITELLM=true
fi

ENABLE_N8N_VAL=$(read_env_var "ENABLE_N8N")
if [ "$ENABLE_N8N_VAL" = "true" ]; then
  WITH_N8N=true
fi

if command -v free >/dev/null 2>&1; then
  TOTAL_MEM_MB=$(free -m | awk '/^Mem:/{print $2}')
  TOTAL_SWAP_MB=$(free -m | awk '/^Swap:/{print $2}')
  if [ "${TOTAL_MEM_MB:-0}" -le 2200 ] && [ "${TOTAL_SWAP_MB:-0}" -eq 0 ]; then
    log_warn "RAM VPS terdeteksi ${TOTAL_MEM_MB}MB tanpa swap. Disarankan tambah swap 2GB agar terhindar dari OOM/CPU 100%:"
    log_warn "  sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile"
  fi
fi

log_success "Konfigurasi siap (Project: $COMPOSE_PROJECT, Image: $AGENT_CORE_IMAGE, LLM: $LLM_PROVIDER_VAL, n8n: $WITH_N8N, litellm: $WITH_LITELLM)."

# ------------------------------------------------------------------------------
# 3. Persiapan Direktori Persisten
# ------------------------------------------------------------------------------
log_info "Mempersiapkan direktori persisten..."
mkdir -p workspace n8n_data .gemini-session/keyrings ollamadata backups
chmod 755 workspace
log_success "Direktori persisten siap."

# ------------------------------------------------------------------------------
# 4. Setup Docker External Network (universal)
# ------------------------------------------------------------------------------
log_info "Memeriksa Docker network '$NETWORK_UNIVERSAL'..."

if ! docker network inspect "$NETWORK_UNIVERSAL" >/dev/null 2>&1; then
  log_info "Membuat network external: $NETWORK_UNIVERSAL..."
  docker network create "$NETWORK_UNIVERSAL"
  log_success "Network '$NETWORK_UNIVERSAL' berhasil dibuat."
else
  log_success "Network '$NETWORK_UNIVERSAL' sudah aktif."
fi

# ------------------------------------------------------------------------------
# 5. Setup Cloudflare Tunnel Container
# ------------------------------------------------------------------------------
log_info "Memeriksa status container Cloudflare Tunnel ($CLOUDFLARED_CONTAINER)..."

if docker ps --format '{{.Names}}' | grep -wq "^${CLOUDFLARED_CONTAINER}$"; then
  log_success "Container '$CLOUDFLARED_CONTAINER' sudah berjalan."
elif docker ps -a --format '{{.Names}}' | grep -wq "^${CLOUDFLARED_CONTAINER}$"; then
  log_info "Container '$CLOUDFLARED_CONTAINER' dalam kondisi berhenti. Menyalakan kembali..."
  docker start "$CLOUDFLARED_CONTAINER"
  log_success "Container '$CLOUDFLARED_CONTAINER' berhasil dinyalakan."
else
  if [ -n "$CLOUDFLARE_TOKEN" ] && [ "$CLOUDFLARE_TOKEN" != "your_tunnel_token_here" ]; then
    log_info "Membuat dan menjalankan container '$CLOUDFLARED_CONTAINER'..."
    docker run -d \
      --name "$CLOUDFLARED_CONTAINER" \
      --restart unless-stopped \
      --network "$NETWORK_UNIVERSAL" \
      cloudflare/cloudflared:latest \
      tunnel --no-autoupdate run --token "$CLOUDFLARE_TOKEN"
    log_success "Container '$CLOUDFLARED_CONTAINER' berhasil dibuat di network '$NETWORK_UNIVERSAL'."
  else
    log_warn "CLOUDFLARE_TUNNEL_TOKEN belum diisi di $ENV_FILE."
    log_warn "Lewati pembuatan container cloudflared otomatis. Jika belum ada, isi CLOUDFLARE_TUNNEL_TOKEN di $ENV_FILE atau jalankan container tunnel secara manual di network '$NETWORK_UNIVERSAL'."
  fi
fi

if docker ps --format '{{.Names}}' | grep -wq "^${CLOUDFLARED_CONTAINER}$"; then
  if ! docker inspect "$CLOUDFLARED_CONTAINER" --format '{{json .NetworkSettings.Networks}}' | grep -q "\"$NETWORK_UNIVERSAL\""; then
    log_info "Menghubungkan '$CLOUDFLARED_CONTAINER' ke network '$NETWORK_UNIVERSAL'..."
    docker network connect "$NETWORK_UNIVERSAL" "$CLOUDFLARED_CONTAINER" || true
  fi

  if docker network inspect "$NETWORK_TUNNEL" >/dev/null 2>&1; then
    if ! docker inspect "$CLOUDFLARED_CONTAINER" --format '{{json .NetworkSettings.Networks}}' | grep -q "\"$NETWORK_TUNNEL\""; then
      log_info "Menghubungkan '$CLOUDFLARED_CONTAINER' ke network '$NETWORK_TUNNEL'..."
      docker network connect "$NETWORK_TUNNEL" "$CLOUDFLARED_CONTAINER" || true
    fi
  fi
fi

# ------------------------------------------------------------------------------
# 6. Idempotent Image Check / Pull & Deploy Stack Produksi
# ------------------------------------------------------------------------------
GHCR_LOGGED_IN=false
IMAGES_UPDATED=false

ensure_ghcr_login() {
  if [ "$GHCR_LOGGED_IN" = false ] && [ -n "$GHCR_USER" ] && [ -n "$GHCR_PASS" ]; then
    log_info "Login ke GitHub Container Registry (ghcr.io) sebagai '$GHCR_USER'..."
    printf '%s\n' "$GHCR_PASS" | docker login ghcr.io -u "$GHCR_USER" --password-stdin
    GHCR_LOGGED_IN=true
  fi
}

pull_service_image() {
  local svc="$1"
  local img="$2"
  if [[ "$img" == ghcr.io/* ]]; then
    ensure_ghcr_login
  fi
  log_info "Mengunduh image '$svc' ($img)..."
  if ! compose_cmd pull "$svc"; then
    if [[ "$img" == ghcr.io/* ]] && [ -z "$GHCR_USER" ] && [ -z "$GHCR_PASS" ]; then
      log_warn "Pull default '$svc' gagal. Mencoba pull anonim (mengabaikan kredensial Docker lokal yang mungkin kadaluarsa)..."
      local tmp_cfg
      tmp_cfg="$(mktemp -d)"
      if DOCKER_CONFIG="$tmp_cfg" compose_cmd pull "$svc"; then
        rm -rf "$tmp_cfg"
        log_success "Pull anonim '$svc' berhasil! Tip: jalankan 'docker logout ghcr.io' jika ada kredensial lama tersimpan."
      else
        rm -rf "$tmp_cfg"
        log_error "Gagal pull image '$svc' ($img)."
        log_warn "Jika package GHCR bersifat private, ubah visibility menjadi Public di GitHub Packages atau isi GHCR_USERNAME dan GHCR_TOKEN di $ENV_FILE."
        exit 1
      fi
    else
      log_error "Gagal pull image '$svc' ($img)."
      exit 1
    fi
  fi
  IMAGES_UPDATED=true
}

get_ghcr_remote_digest() {
  local img="$1"
  command -v curl >/dev/null 2>&1 || return 1
  [[ "$img" == ghcr.io/*/* ]] || return 1
  # Skip tag lookup when pinned by @sha256
  [[ "$img" == *@* ]] && return 1

  local rest="${img#ghcr.io/}"
  local repo="${rest%%:*}"
  local tag="latest"
  if [[ "$rest" == *:* ]]; then
    tag="${rest##*:}"
  fi

  local token
  token="$(curl -fsSL --max-time 8 "https://ghcr.io/token?scope=repository:${repo}:pull" 2>/dev/null | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')"
  [ -n "$token" ] || return 1

  curl -fsSI --max-time 8 \
    -H "Authorization: Bearer ${token}" \
    -H "Accept: application/vnd.oci.image.index.v1+json,application/vnd.docker.distribution.manifest.list.v2+json,application/vnd.docker.distribution.manifest.v2+json" \
    "https://ghcr.io/v2/${repo}/manifests/${tag}" 2>/dev/null \
    | tr -d '\r' | awk -F': ' 'tolower($1)=="docker-content-digest"{print $2}' | tail -n 1
}

ensure_app_image_idempotent() {
  local svc="$AGENT_CONTAINER"
  local img="$AGENT_CORE_IMAGE"

  if [ "$NO_PULL" = true ]; then
    if docker image inspect "$img" >/dev/null 2>&1; then
      log_success "Mode --no-pull: menggunakan image lokal '$img'."
      return 0
    fi
    log_warn "Image lokal '$img' belum tersedia; tetap mengunduh dari registry..."
  fi

  local before_id=""
  before_id="$(docker image inspect --format '{{.Id}}' "$img" 2>/dev/null || true)"

  if [ -n "$before_id" ] && [ -z "$GHCR_USER" ] && [ -z "$GHCR_PASS" ]; then
    local remote_digest=""
    remote_digest="$(get_ghcr_remote_digest "$img" || true)"
    if [ -n "$remote_digest" ]; then
      local local_digests=""
      local_digests="$(docker image inspect --format '{{range .RepoDigests}}{{.}}{{"\n"}}{{end}}' "$img" 2>/dev/null || true)"
      if printf '%s\n' "$local_digests" | grep -Fq "@${remote_digest}"; then
        log_success "Image '$svc' sudah versi terbaru (${remote_digest:0:19}...), lewati pull."
        return 0
      fi
    fi
  fi

  pull_service_image "$svc" "$img"
  local after_id=""
  after_id="$(docker image inspect --format '{{.Id}}' "$img" 2>/dev/null || true)"
  if [ "$before_id" = "$after_id" ] && [ -n "$before_id" ]; then
    IMAGES_UPDATED=false
    log_success "Image '$svc' tidak berubah (digest sama)."
  fi
}

ensure_infra_image_idempotent() {
  local svc="$1"
  local img="$2"

  if [ "$PULL_ALL" = true ] && [ "$NO_PULL" != true ]; then
    pull_service_image "$svc" "$img"
    return 0
  fi

  if docker image inspect "$img" >/dev/null 2>&1; then
    log_success "Image '$svc' ($img) sudah tersedia lokal, lewati pull."
  else
    pull_service_image "$svc" "$img"
  fi
}

snapshot_running_state() {
  local ids
  ids="$(compose_cmd ps -q 2>/dev/null | sort || true)"
  if [ -z "$ids" ]; then
    printf ''
    return 0
  fi
  # shellcheck disable=SC2086
  docker inspect --format '{{.Name}}|{{.Image}}|{{.State.Status}}|{{.State.StartedAt}}' $ids 2>/dev/null | sort || true
}

ensure_infra_image_idempotent "postgres" "pgvector/pgvector:pg16"
ensure_infra_image_idempotent "redis" "redis:7-alpine"
if [ "$WITH_N8N" = true ]; then
  ensure_infra_image_idempotent "n8n" "docker.n8n.io/n8nio/n8n:latest"
fi
if [ "$WITH_LITELLM" = true ]; then
  ensure_infra_image_idempotent "litellm" "ghcr.io/berriai/litellm:main-latest"
fi
if [ "$WITH_OLLAMA" = true ]; then
  ensure_infra_image_idempotent "ollama" "ollama/ollama:latest"
fi
ensure_app_image_idempotent

log_info "Menyelaraskan stack produksi Security Auditing Bot..."
if [ "$WITH_LITELLM" != true ] && docker ps -a --format '{{.Names}}' | grep -wq "^litellm-proxy$"; then
  log_info "Menghentikan container 'litellm-proxy' (tidak dibutuhkan karena LLM_PROVIDER=${LLM_PROVIDER_VAL})..."
  docker rm -f litellm-proxy >/dev/null 2>&1 || true
fi
if [ "$WITH_N8N" != true ] && docker ps -a --format '{{.Names}}' | grep -wq "^n8n-orchestrator$"; then
  log_info "Menghentikan container 'n8n-orchestrator' (nonaktif untuk hemat RAM/CPU; aktifkan via ENABLE_N8N=true atau --with-n8n)..."
  docker rm -f n8n-orchestrator >/dev/null 2>&1 || true
fi

STATE_BEFORE="$(snapshot_running_state)"
compose_cmd up -d --remove-orphans
STATE_AFTER="$(snapshot_running_state)"

if [ "$STATE_BEFORE" = "$STATE_AFTER" ] && [ -n "$STATE_AFTER" ]; then
  log_success "Tidak ada perubahan image/konfigurasi; seluruh container tetap berjalan tanpa recreate."
elif [ "$IMAGES_UPDATED" = true ]; then
  log_info "Membersihkan dangling image lama..."
  docker image prune -f >/dev/null 2>&1 || true
fi

# ------------------------------------------------------------------------------
# 7. Validasi Kesiapan Layanan (Healthcheck & Readiness)
# ------------------------------------------------------------------------------
DB_CONTAINER=$(compose_cmd ps -q postgres 2>/dev/null || true)
if [ -n "$DB_CONTAINER" ]; then
  DB_STATUS=$(docker inspect --format='{{if .State.Health}}{{.State.Health.Status}}{{else}}running{{end}}' "$DB_CONTAINER" 2>/dev/null || echo "starting")
  if [ "$DB_STATUS" = "healthy" ] || [ "$DB_STATUS" = "running" ]; then
    log_success "Database PostgreSQL siap ($DB_STATUS)."
  else
    log_info "Menunggu database PostgreSQL siap..."
    DB_ATTEMPTS=0
    DB_MAX_ATTEMPTS=20
    while [ "$DB_ATTEMPTS" -lt "$DB_MAX_ATTEMPTS" ]; do
      DB_STATUS=$(docker inspect --format='{{if .State.Health}}{{.State.Health.Status}}{{else}}running{{end}}' "$DB_CONTAINER" 2>/dev/null || echo "starting")
      if [ "$DB_STATUS" = "healthy" ] || [ "$DB_STATUS" = "running" ]; then
        log_success "Database PostgreSQL siap ($DB_STATUS)."
        break
      fi
      sleep 2
      DB_ATTEMPTS=$((DB_ATTEMPTS + 1))
    done
  fi
fi

if compose_cmd exec -T "$AGENT_CONTAINER" curl -fsS http://127.0.0.1:8000/health 2>/dev/null | grep -q '"healthy"'; then
  log_success "$AGENT_CONTAINER merespon healthy!"
else
  log_info "Menunggu $AGENT_CONTAINER siap melayani traffic..."
  ATTEMPTS=0
  MAX_ATTEMPTS=45

  until compose_cmd exec -T "$AGENT_CONTAINER" curl -fsS http://127.0.0.1:8000/health 2>/dev/null | grep -q '"healthy"'; do
    ATTEMPTS=$((ATTEMPTS + 1))
    if [ "$ATTEMPTS" -ge "$MAX_ATTEMPTS" ]; then
      log_warn "Aplikasi membutuhkan waktu lebih lama untuk bootstrap. Cek log dengan: docker compose -f $COMPOSE_FILE logs -f $AGENT_CONTAINER"
      break
    fi
    sleep 2
  done

  if [ "$ATTEMPTS" -lt "$MAX_ATTEMPTS" ]; then
    log_success "$AGENT_CONTAINER merespon healthy!"
  fi
fi

echo -e "${GREEN}${BOLD}"
echo "================================================================="
echo "   DEPLOYMENT / UPDATE SELESAI & AKTIF"
echo "================================================================="
echo -e "${NC}"
echo -e "  App Image     : ${CYAN}${AGENT_CORE_IMAGE}${NC}"
echo -e "  Public Domain : ${CYAN}${PUBLIC_DOMAIN}${NC}"
echo -e "  Local Host    : ${CYAN}http://127.0.0.1:${AGENT_PORT}${NC}"
echo -e "  n8n (Local)   : ${CYAN}http://127.0.0.1:$(read_env_var "N8N_PORT" | awk '{print ($1 != "" ? $1 : "5678")}')${NC}"
echo -e "  Cloudflare    : Container '${CLOUDFLARED_CONTAINER}' -> http://${AGENT_CONTAINER}:8000"
echo ""
echo -e "Perintah bantuan:"
echo -e "  - Lihat log aplikasi : ${YELLOW}docker compose -f $COMPOSE_FILE logs -f ${AGENT_CONTAINER}${NC}"
echo -e "  - Lihat log tunnel   : ${YELLOW}docker logs -f ${CLOUDFLARED_CONTAINER}${NC}"
echo -e "  - Update / redeploy  : ${YELLOW}./deploy-prod.sh${NC}"
echo ""
