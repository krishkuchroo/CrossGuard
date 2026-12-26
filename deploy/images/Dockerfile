# The images of every CrossGuard service. One target per service; the context is the repository.
#   docker build -f deploy/images/Dockerfile --target api .
# Every outside image is named by tag and digest, every download by checksum.
# scanners.txt is made from scanners.in with the command in its first lines.

# Equal to TOOL_PINS in the pipeline; a scanner that reports another version is a tool error.
ARG GITLEAKS_VERSION=8.30.1
ARG OSV_SCANNER_VERSION=2.4.0
ARG CLAUDE_VERSION=2.1.354

FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS python

FROM python AS uv
COPY --from=ghcr.io/astral-sh/uv:0.12.1@sha256:cf4eedcaa81655197f625739489effcbe71b61ceb1506f332c3facae5deceded /uv /usr/local/bin/uv
# Compiled here, because the containers cannot keep what they compile: their root is read-only.
ENV UV_PYTHON_DOWNLOADS=never UV_LINK_MODE=copy UV_NO_CACHE=1 UV_COMPILE_BYTECODE=1

# The crossguard command and the packages it needs, at the versions of uv.lock.
FROM uv AS build
WORKDIR /src
COPY pyproject.toml uv.lock ./
COPY packages packages
COPY services services
COPY cli cli
COPY harness harness
COPY action action
COPY eval eval
ENV UV_PROJECT_ENVIRONMENT=/opt/crossguard
RUN uv sync --frozen --no-dev --no-editable --package crossguard-cli

FROM python AS base
COPY --from=build /opt/crossguard /opt/crossguard
# HOME is on the tmpfs: the root file system is read-only and the user has no home.
ENV PATH=/opt/crossguard/bin:/usr/local/bin:/usr/bin:/bin \
    HOME=/tmp \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1
# A new named volume takes the mode of the directory it is mounted on, so with 1777 any user can
# make its own work directory there.
RUN mkdir -p /etc/crossguard && install -d -m 1777 /var/lib/crossguard/checkouts
USER 1000:1000
ENTRYPOINT ["crossguard"]

FROM base AS api

FROM base AS worker-sandbox

# --- worker-scan: gitleaks, osv-scanner, semgrep, bandit and git ---

FROM python AS scanners-amd64
ARG GITLEAKS_VERSION
ARG OSV_SCANNER_VERSION
ADD --checksum=sha256:551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz /tmp/gitleaks.tar.gz
ADD --checksum=sha256:15314940c10d26af9c6649f150b8a47c1262e8fc7e17b1d1029b0e479e8ed8a0 https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_amd64 /tmp/osv-scanner

FROM python AS scanners-arm64
ARG GITLEAKS_VERSION
ARG OSV_SCANNER_VERSION
ADD --checksum=sha256:e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080 https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_arm64.tar.gz /tmp/gitleaks.tar.gz
ADD --checksum=sha256:44e580752910f0ff36ec99aff59af20f65df1e859aa31e5605a8f0d055b496e9 https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_arm64 /tmp/osv-scanner

FROM scanners-${TARGETARCH} AS scanner-binaries
RUN mkdir /out \
    && tar -xzf /tmp/gitleaks.tar.gz -C /tmp gitleaks \
    && install -m 0755 /tmp/gitleaks /tmp/osv-scanner /out/

# Their own environment: semgrep's dependencies need not agree with the service's.
FROM uv AS scanner-environment
COPY deploy/images/scanners.txt /tmp/scanners.txt
RUN uv venv /opt/scanners \
    && uv pip install --python /opt/scanners/bin/python --require-hashes -r /tmp/scanners.txt

FROM base AS worker-scan
USER 0:0
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*
COPY --from=scanner-binaries /out/ /usr/local/bin/
COPY --from=scanner-environment /opt/scanners /opt/scanners
# After the service's own directory, so that `python` stays the service's.
ENV PATH=/opt/crossguard/bin:/opt/scanners/bin:/usr/local/bin:/usr/bin:/bin
USER 1000:1000

# --- worker-llm: the model's command line tool, from the npm archive of its platform ---

FROM python AS claude-amd64
ARG CLAUDE_VERSION
ADD https://registry.npmjs.org/@anthropic-ai/claude-code-linux-x64/-/claude-code-linux-x64-${CLAUDE_VERSION}.tgz /tmp/claude.tgz
RUN echo "f9ed3414ca370ccfc92c40fbc54761b13ec318a8331ae0ae150e13b11c5bd0ea88d982542a3dade93e315259f95809b72c46fd10c5ce182800da18947e1303cd  /tmp/claude.tgz" | sha512sum -c -

FROM python AS claude-arm64
ARG CLAUDE_VERSION
ADD https://registry.npmjs.org/@anthropic-ai/claude-code-linux-arm64/-/claude-code-linux-arm64-${CLAUDE_VERSION}.tgz /tmp/claude.tgz
RUN echo "ecdba19ada6c2f2fc0e12020ecc5354ad3cc4a39eedb4031d6d077636d9ad6b8a7651f5b876c65e7c7aaa2d53c865b5b72b41fae1bc791e51ad2d7cf9744cbe0  /tmp/claude.tgz" | sha512sum -c -

FROM claude-${TARGETARCH} AS claude-binary
RUN mkdir /out \
    && tar -xzf /tmp/claude.tgz -C /tmp package/claude \
    && install -m 0755 /tmp/package/claude /out/claude

FROM base AS worker-llm
COPY --from=claude-binary /out/claude /usr/local/bin/claude

# --- sandbox-launcher: the Docker command line and its build plugin ---

FROM base AS sandbox-launcher
COPY --from=docker:29.10.2-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439 /usr/local/bin/docker /usr/local/bin/docker
# In a system directory, because the launcher gives each call an empty DOCKER_CONFIG.
COPY --from=docker:29.10.2-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439 /usr/local/libexec/docker/cli-plugins/docker-buildx /usr/local/libexec/docker/cli-plugins/docker-buildx

# --- loadtest: fake GitHub, stub model and sender, for docker-compose.loadtest.yml only ---

FROM build AS loadtest-build
# --inexact keeps the crossguard command that is already there
RUN uv sync --frozen --no-dev --no-editable --inexact --package crossguard-loadtest

FROM base AS loadtest
COPY --from=loadtest-build /opt/crossguard /opt/crossguard
