# Data access proxy image. Build from the repository root:
#
#   docker build -f lc/proxy/Dockerfile -t nemo-data-proxy:latest .
FROM python:3.12-slim

WORKDIR /app
COPY lc/proxy/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

# Only what the proxy imports: the shared OAuth verifier (C) and the proxy itself.
COPY lc/oauth lc/oauth
COPY lc/proxy lc/proxy

USER 65532:65532
EXPOSE 8080
CMD ["uvicorn", "--factory", "lc.proxy.postgres:create_app_from_env", "--host", "0.0.0.0", "--port", "8080"]
