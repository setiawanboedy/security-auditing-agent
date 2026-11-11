FROM python:3.11-slim

# Prevent Python from writing .pyc files and enable unbuffered logging
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive

WORKDIR /opt/agent-core

# Install system dependencies, Git, Docker CLI, and tools to install Trivy
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    git \
    ca-certificates \
    gnupg \
    lsb-release \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Install Docker CLI (client only, to talk to mounted /var/run/docker.sock)
RUN install -m 0755 -d /etc/apt/keyrings \
    && curl -fsSL https://download.docker.com/linux/debian/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg \
    && chmod a+r /etc/apt/keyrings/docker.gpg \
    && echo "deb [arch="$(dpkg --print-architecture)" signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/debian "$(. /etc/os-release && echo "$VERSION_CODENAME")" stable" | tee /etc/apt/sources.list.d/docker.list > /dev/null \
    && apt-get update && apt-get install -y --no-install-recommends \
    docker-ce-cli \
    && rm -rf /var/lib/apt/lists/*

# Install Trivy CLI
RUN curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin

# Install Antigravity CLI (agy)
RUN curl -fsSL https://antigravity.google/cli/install.sh | bash -s -- --dir /usr/local/bin

# Install Semgrep CLI and Python project dependencies
COPY requirements.txt /opt/agent-core/requirements.txt
RUN pip install --no-cache-dir -U pip setuptools wheel \
    && pip install --no-cache-dir -r /opt/agent-core/requirements.txt \
    && pip install --no-cache-dir semgrep

# Copy application source code and custom rules
COPY src/ /opt/agent-core/src/
COPY semgrep-rules/ /opt/agent-core/semgrep-rules/
COPY terminal_jail.rc /etc/terminal_jail.rc
RUN echo "[ -f /etc/terminal_jail.rc ] && . /etc/terminal_jail.rc" >> /root/.bashrc \
    && echo "[ -f /etc/terminal_jail.rc ] && . /etc/terminal_jail.rc" >> /etc/bash.bashrc

# Set Python path so `src` is importable and configure git safe directory
ENV PYTHONPATH=/opt/agent-core
RUN git config --global --add safe.directory "*"

# Set container default working directory to isolated workspace
WORKDIR /app/workspace

EXPOSE 8000

CMD ["uvicorn", "src.api.main:app", "--app-dir", "/opt/agent-core", "--host", "0.0.0.0", "--port", "8000"]

