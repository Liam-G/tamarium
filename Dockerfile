# Reproducible Tamarium proof runner with SHA-256-pinned Tamarin 1.12.0 & Maude 3.5.1.
# Designed for Linux x86_64 and cross-platform execution via --platform linux/amd64
# on macOS (Apple Silicon / Intel), Windows, and ARM64 hosts.
FROM --platform=linux/amd64 ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/tamarium/.tools/bin:/opt/tamarium/.tools/maude:${PATH}" \
    MAUDE_LIB="/opt/tamarium/.tools/maude"

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      graphviz \
      libffi8 \
      libgmp10 \
      libncurses6 \
      python3 \
      python3-pip \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/tamarium

COPY pyproject.toml README.md LICENSE suite.json assurance.json toolchain.json ./
COPY src/ ./src/
COPY protocols/ ./protocols/
COPY tools/ ./tools/
COPY proofctl.py assurance.py workflows.py tamarin_text.py ./

RUN python3 tools/bootstrap.py --project /opt/tamarium \
    && rm -rf /opt/tamarium/.tools/downloads \
    && pip install --no-cache-dir --break-system-packages --no-deps .

WORKDIR /workspace

ENTRYPOINT ["tamarium"]
CMD ["doctor"]
