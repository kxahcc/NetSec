FROM python:3.13-slim

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        dnsutils \
        file \
        binutils \
        jq \
        netcat-openbsd \
        nmap \
        openssl \
        sqlmap \
    && rm -rf /var/lib/apt/lists/*

ARG INSTALL_PLAYWRIGHT=0

WORKDIR /opt/netsec
COPY . /opt/netsec
RUN pip install --no-cache-dir --no-compile . \
    && if [ "$INSTALL_PLAYWRIGHT" = "1" ]; then \
         pip install --no-cache-dir playwright \
         && python -m playwright install --with-deps chromium; \
       fi
WORKDIR /work

# Single-process headless mode; SQLite and artifact volume only.
ENTRYPOINT ["netsec"]
CMD ["--help"]
# Example:
# docker run --rm -v /host/challenges:/work netsec run --task challenge.yaml
