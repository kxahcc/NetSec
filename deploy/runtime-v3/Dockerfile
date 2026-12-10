FROM python:3.13-slim

WORKDIR /opt/netsec
COPY . /opt/netsec
RUN pip install --no-cache-dir .
WORKDIR /work

# Single-process headless mode; SQLite and artifact volume only.
ENTRYPOINT ["netsec"]
CMD ["--help"]
# Example:
# docker run --rm -v /host/challenges:/work netsec run --task challenge.yaml
