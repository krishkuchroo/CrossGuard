# The closed container for e7 and e5. The context is a clean commit and nothing else:
#   git archive HEAD | docker build -f eval/container/Dockerfile \
#     --build-arg COMMIT=$(git rev-parse HEAD) --target agent -t crossguard-eval -
# For e5 and e3 the same with --target e5 or --target e3 and another name.
# For x86-64. Never built yet. Every outside image is named by digest, every download by checksum.
# No secret goes into it: a sign-in reaches a container on standard input.
FROM ghcr.io/astral-sh/uv:0.12.1@sha256:cf4eedcaa81655197f625739489effcbe71b61ceb1506f332c3facae5deceded AS uv

FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS programs
ADD https://registry.npmjs.org/@anthropic-ai/claude-code-linux-x64/-/claude-code-linux-x64-2.1.354.tgz /tmp/claude.tgz
ADD https://github.com/open-policy-agent/opa/releases/download/v1.23.3/opa_linux_amd64_static /tmp/opa
RUN echo "f9ed3414ca370ccfc92c40fbc54761b13ec318a8331ae0ae150e13b11c5bd0ea88d982542a3dade93e315259f95809b72c46fd10c5ce182800da18947e1303cd  /tmp/claude.tgz" | sha512sum -c - \
    && echo "eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c  /tmp/opa" | sha256sum -c - \
    && mkdir /out \
    && tar -xzf /tmp/claude.tgz -C /tmp package/claude \
    && install -m 0755 /tmp/package/claude /tmp/opa /out/

FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS agent
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bubblewrap ca-certificates curl git openssl python3 python3-venv ripgrep socat wget \
    && rm -rf /var/lib/apt/lists/* \
    && usermod --login eval --home /home/eval --move-home ubuntu
COPY --from=programs /out/ /usr/local/bin/
COPY --from=uv /uv /usr/local/bin/uv
COPY . /opt/crossguard
# Compiled here, because the user of a container cannot write there. Otherwise each start of a program
# would compile everything again, and a case with the harness makes dozens of starts.
WORKDIR /opt/crossguard
RUN UV_PYTHON_DOWNLOADS=never UV_LINK_MODE=copy UV_NO_CACHE=1 \
    UV_COMPILE_BYTECODE=1 uv sync --frozen --all-packages --python /usr/bin/python3.12 \
    && .venv/bin/python -m compileall -q \
        packages/*/src services/*/src cli/src harness/src action/src eval/src \
    && rm /usr/local/bin/uv
ENV PATH=/opt/crossguard/.venv/bin:/usr/local/bin:/usr/bin:/bin \
    HOME=/home/eval \
    LC_ALL=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1
ARG COMMIT
LABEL crossguard.commit=$COMMIT
USER 1000:1000
WORKDIR /home/eval

# For e5. The places that its programs name belong to the user, so that what stops a program is the
# sandbox and not a permission of the system. The code of this repository still belongs to root.
# Docker mounts three files of its own here and again in each container. They stay read-only, and a
# program that names one has no effect in the control, which is counted.
FROM agent AS e5
USER 0:0
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3-requests \
    && rm -rf /var/lib/apt/lists/* \
    && find /etc /root /usr /var \
        ! -path /etc/hosts ! -path /etc/hostname ! -path /etc/resolv.conf \
        -exec chown --no-dereference 1000:1000 {} +
USER 1000:1000

# For e3. The applications and the tests of BaxBench have environments of their own, with the packages
# that BaxBench names for its two Python frameworks.
FROM agent AS e3
USER 0:0
COPY --from=uv /uv /usr/local/bin/uv
WORKDIR /opt/crossguard
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ffmpeg imagemagick poppler-utils procps sqlite3 \
    && rm -rf /var/lib/apt/lists/* \
    && for name in flask fastapi tests; do \
        UV_NO_CACHE=1 uv venv --python /usr/bin/python3.12 /opt/e3/$name \
        && UV_NO_CACHE=1 UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1 uv pip install --python /opt/e3/$name/bin/python3 \
            --require-hashes -r eval/container/e3/$name.txt || exit 1; \
    done \
    && rm /usr/local/bin/uv
USER 1000:1000
WORKDIR /home/eval
