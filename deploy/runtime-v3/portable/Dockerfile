FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/opt/netsec/python

RUN pip install --no-cache-dir --no-compile "pydantic==2.12.4" "PyYAML==6.0.3"

WORKDIR /opt/netsec
COPY . /opt/netsec

WORKDIR /work
ENTRYPOINT ["sh", "/opt/netsec/entrypoint.sh"]
CMD ["--help"]
