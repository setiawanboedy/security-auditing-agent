#!/usr/bin/env bash
set -e

# ==============================================================================
# Autonomous Security Auditing Bot - WSL & Linux Quick Launcher
# Usage in WSL / Linux Terminal:
#   chmod +x run_wsl.sh
#   ./run_wsl.sh
# ==============================================================================

# ANSI Colors for clean terminal output
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

echo -e "${CYAN}==================================================================${NC}"
echo -e "${CYAN}🛡️  Autonomous Security Auditing & Auto-Remediation Bot (WSL Launcher)${NC}"
echo -e "${CYAN}==================================================================${NC}"

# 1. Check if Docker is installed
if ! command -v docker &> /dev/null; then
    echo -e "${RED}❌ Error: Docker is not installed in WSL.${NC}"
    echo -e "   Please install Docker Engine or enable Docker Desktop WSL 2 integration."
    echo -e "   Guide: https://docs.docker.com/desktop/wsl/"
    exit 1
fi

# 2. Check if Docker daemon is running
if ! docker info &> /dev/null; then
    echo -e "${YELLOW}⚠️  Docker daemon is not running. Attempting to start service...${NC}"
    if command -v sudo &> /dev/null; then
        sudo service docker start || true
    fi

    # Check again
    if ! docker info &> /dev/null; then
        echo -e "${RED}❌ Error: Could not connect to Docker daemon.${NC}"
        echo -e "   If using Docker Desktop on Windows, please start Docker Desktop and ensure"
        echo -e "   'Settings > Resources > WSL integration' is enabled for your distribution."
        echo -e "   If using native Docker in WSL, run: sudo service docker start"
        exit 1
    fi
fi
echo -e "${GREEN}✔ Docker daemon is active and responding.${NC}"

# 3. Determine docker compose command (v2 plugin or v1 standalone)
if docker compose version &> /dev/null; then
    DOCKER_COMPOSE="docker compose"
elif command -v docker-compose &> /dev/null; then
    DOCKER_COMPOSE="docker-compose"
else
    echo -e "${RED}❌ Error: Neither 'docker compose' nor 'docker-compose' was found.${NC}"
    echo -e "   Please install the docker-compose-plugin (sudo apt-get install docker-compose-plugin)."
    exit 1
fi
echo -e "${GREEN}✔ Using Compose tool: ${DOCKER_COMPOSE}${NC}"

# 4. Initialize .env file if missing
if [ ! -f ".env" ]; then
    echo -e "${YELLOW}📄 .env not found. Creating from .env.example...${NC}"
    cp .env.example .env
fi
echo -e "${GREEN}✔ Environment configuration file (.env) is ready.${NC}"

# 5. Create persistent volume directories with correct permissions
echo -e "${BLUE}📁 Initializing persistent storage directories...${NC}"
mkdir -p workspace pgdata redisdata n8n_data letsencrypt ollamadata
chmod 777 workspace
touch letsencrypt/acme.json 2>/dev/null || true
chmod 600 letsencrypt/acme.json 2>/dev/null || true

# 6. Build and launch Docker Compose stack
echo -e "${BLUE}🚀 Building and launching all services in background...${NC}"
$DOCKER_COMPOSE up -d --build

# 7. Wait for Agent Core healthcheck
echo -e "${BLUE}⏳ Waiting for security-agent-core to be ready...${NC}"
MAX_RETRIES=20
COUNT=0
HEALTHY=false

while [ $COUNT -lt $MAX_RETRIES ]; do
    if curl -s http://localhost:8000/health | grep -q '"healthy"'; then
        HEALTHY=true
        break
    fi
    sleep 2
    COUNT=$((COUNT + 1))
    echo -n "."
done
echo ""

# 8. Display Results & Access Dashboard
if [ "$HEALTHY" = true ]; then
    echo -e "${GREEN}==================================================================${NC}"
    echo -e "${GREEN}🎉 All services are UP and HEALTHY!${NC}"
    echo -e "${GREEN}==================================================================${NC}"
else
    echo -e "${YELLOW}==================================================================${NC}"
    echo -e "${YELLOW}⚠️  Containers started, but Agent Core healthcheck took longer than expected.${NC}"
    echo -e "${YELLOW}   Check logs with: ${DOCKER_COMPOSE} logs -f${NC}"
    echo -e "${YELLOW}==================================================================${NC}"
fi

# Detect IP address
WSL_IP=$(hostname -I 2>/dev/null | awk '{print $1}' || echo "localhost")

echo -e "\n${CYAN}📌 Buka layanan berikut langsung dari browser Windows Anda:${NC}"
echo -e "   ------------------------------------------------------------"
echo -e "   🛡️  ${GREEN}Web Control Panel & Dashboard${NC} : ${BLUE}http://localhost:8000/${NC} (atau http://${WSL_IP}:8000/)"
echo -e "   💻 ${GREEN}Interactive Web Terminal${NC}     : ${BLUE}http://localhost:8000/terminal${NC}"
echo -e "   🔄 ${GREEN}n8n Workflow Orchestrator${NC}    : ${BLUE}http://localhost:5678/${NC}"
echo -e "   🧠 ${GREEN}LiteLLM Proxy Gateway${NC}        : ${BLUE}http://localhost:4000/${NC}"
echo -e "   ------------------------------------------------------------"
echo -e "\n${CYAN}💡 Perintah Bantuan:${NC}"
echo -e "   - Melihat log real-time : ${YELLOW}${DOCKER_COMPOSE} logs -f security-agent-core${NC}"
echo -e "   - Menghentikan sistem   : ${YELLOW}${DOCKER_COMPOSE} down${NC}\n"
