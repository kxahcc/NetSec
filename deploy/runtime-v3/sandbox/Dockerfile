FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        binutils \
        ca-certificates \
        checksec \
        curl \
        file \
        git \
        jq \
        openssl \
        quickjs \
        tshark \
        unzip \
        xxd \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m pip install --no-cache-dir ROPGadget==7.7 \
    && useradd --uid 65532 --create-home --home-dir /tmp/runtime-user runtime-user

WORKDIR /workspace
USER 65532:65532

# Runtime V3 supplies the command. The image intentionally has no default
# entrypoint and never mounts the host Docker socket or model secret paths.
CMD ["sleep", "infinity"]
