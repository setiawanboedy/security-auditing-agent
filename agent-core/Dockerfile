FROM python:3.11-slim

# Prevent Python from writing .pyc files and enable unbuffered logging
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive

WORKDIR /opt/agent-core

# Install system dependencies, Git, Docker CLI, and keyring/D-Bus tools for persistent auth
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    git \
    ca-certificates \
    gnupg \
    lsb-release \
    build-essential \
    dbus-x11 \
    gnome-keyring \
    libsecret-tools \
    && rm -rf /var/lib/apt/lists/*

# Install Docker CLI (client only, to talk to mounted /var/run/docker.sock)
RUN install -m 0755 -d /etc/apt/keyrings \
    && curl -fsSL https://download.docker.com/linux/debian/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg \
    && chmod a+r /etc/apt/keyrings/docker.gpg \
    && echo "deb [arch="$(dpkg --print-architecture)" signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/debian "$(. /etc/os-release && echo "$VERSION_CODENAME")" stable" | tee /etc/apt/sources.list.d/docker.list > /dev/null \
    && apt-get update && apt-get install -y --no-install-recommends \
    docker-ce-cli \
    && rm -rf /var/lib/apt/lists/*

# Install Trivy CLI (pinned release version for reproducible builds)
ARG TRIVY_VERSION=0.76.2
RUN ARCH="$(dpkg --print-architecture)" \
    && case "$ARCH" in \
        amd64) TRIVY_ARCH="64bit" ;; \
        arm64) TRIVY_ARCH="ARM64" ;; \
        *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;; \
    esac \
    && mkdir -p /tmp/trivy \
    && curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${TRIVY_ARCH}.tar.gz" -o /tmp/trivy/trivy.tar.gz \
    && tar -xzf /tmp/trivy/trivy.tar.gz -C /tmp/trivy \
    && install -m 0755 /tmp/trivy/trivy /usr/local/bin/trivy \
    && rm -rf /tmp/trivy \
    && trivy --version

# Install Antigravity CLI (agy)
RUN curl -fsSL https://antigravity.google/cli/install.sh | bash -s -- --dir /usr/local/bin

# Install Semgrep CLI and Python project dependencies
COPY requirements.txt /opt/agent-core/requirements.txt
RUN pip install --no-cache-dir -U pip setuptools wheel \
    && pip install --no-cache-dir -r /opt/agent-core/requirements.txt \
    && pip install --no-cache-dir semgrep

# Copy application source code, custom rules, and entrypoint
COPY src/ /opt/agent-core/src/
COPY semgrep-rules/ /opt/agent-core/semgrep-rules/
COPY terminal_jail.rc /etc/terminal_jail.rc
COPY entrypoint.sh /opt/agent-core/entrypoint.sh
RUN chmod +x /opt/agent-core/entrypoint.sh \
    && echo "[ -f /etc/terminal_jail.rc ] && . /etc/terminal_jail.rc" >> /root/.bashrc \
    && echo "[ -f /etc/terminal_jail.rc ] && . /etc/terminal_jail.rc" >> /etc/bash.bashrc

# Set Python path so `src` is importable, configure persistent XDG path and git safe directory
ENV PYTHONPATH=/opt/agent-core \
    XDG_DATA_HOME=/root/.local/share
RUN git config --global --add safe.directory "*"

# Set container default working directory to isolated workspace
WORKDIR /app/workspace

EXPOSE 8000

ENTRYPOINT ["/opt/agent-core/entrypoint.sh"]
CMD ["uvicorn", "src.api.main:app", "--app-dir", "/opt/agent-core", "--host", "0.0.0.0", "--port", "8000"]

