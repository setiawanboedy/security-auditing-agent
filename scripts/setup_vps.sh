#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Autonomous Security Auditing & Auto-Remediation Bot
# VPS Quick Setup & Initialization Script (Ubuntu 22.04 / 24.04 / Debian 12)
# ==============================================================================

echo "=========================================================="
echo "🚀 Initializing Autonomous Security Auditing Bot VPS Environment"
echo "=========================================================="

# 1. Update system packages
echo "📦 Updating system packages..."
sudo apt-get update -y && sudo apt-get upgrade -y
sudo apt-get install -y curl git ufw ca-certificates gnupg lsb-release

# 2. Install Docker & Docker Compose if not present
if ! command -v docker &> /dev/null; then
    echo "🐳 Docker not found. Installing Docker Engine..."
    sudo install -m 0755 -d /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
    sudo chmod a+r /etc/apt/keyrings/docker.gpg
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
    sudo apt-get update -y
    sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
    
    # Add current user to docker group
    sudo usermod -aG docker "$USER"
    echo "✅ Docker successfully installed."
else
    echo "✅ Docker is already installed: $(docker --version)"
fi

# 3. Create persistent directories and set permissions
echo "📁 Setting up persistent volumes..."
mkdir -p workspace pgdata redisdata n8n_data letsencrypt
chmod 777 workspace
touch letsencrypt/acme.json
chmod 600 letsencrypt/acme.json

# 4. Initialize .env file if it doesn't exist
if [ ! -f .env ]; then
    echo "📄 Creating .env from .env.example..."
    cp .env.example .env
    echo "⚠️  IMPORTANT: Please edit .env with your actual API keys (ANTHROPIC_API_KEY / OPENAI_API_KEY, GITHUB_TOKEN)!"
fi

# 5. Configure firewall (UFW)
if command -v ufw &> /dev/null; then
    echo "🛡️ Configuring UFW Firewall..."
    sudo ufw allow 22/tcp     # SSH
    sudo ufw allow 80/tcp     # HTTP (Traefik ACME challenge)
    sudo ufw allow 443/tcp    # HTTPS (Traefik SSL)
    sudo ufw --force enable || true
fi

echo "=========================================================="
echo "🎉 VPS Setup Complete!"
echo "Next steps:"
echo " 1. nano .env   (Fill in your API keys)"
echo " 2. docker compose up -d --build"
echo " 3. Access n8n at http://<vps-ip>:5678 or your configured domain"
echo "=========================================================="
