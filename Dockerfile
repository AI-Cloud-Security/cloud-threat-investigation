# Cloud Threat Investigation — single-user workspace container.
# Build:  docker build -t cloud-threat-investigation .
# Run:    docker run --rm -p 127.0.0.1:8765:8765 -v cti-workspace:/workspace cloud-threat-investigation
#         Pass cloud credentials for live connections through the provider's usual environment
#         variables or a mounted read-only credentials file, never through image layers.
# Open:   http://127.0.0.1:8765
# Pinned by digest for reproducible builds; Dependabot proposes updates.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN useradd --create-home --uid 10001 analyst \
    && mkdir /workspace && chown analyst:analyst /workspace

WORKDIR /app
COPY requirements.txt requirements-connectors.txt pyproject.toml MANIFEST.in README.md ./
COPY src ./src
# Connector SDKs (boto3, azure-eventhub, azure-identity, google-cloud-pubsub) and the optional
# AI assistant SDKs (anthropic, openai) are included, at the versions pinned in requirements-connectors.txt.
# AI summaries stay off unless the container is started with CTI_AI_ASSISTANT=1.
RUN pip install -r requirements.txt && pip install ".[connectors,ai]" -c requirements-connectors.txt

USER analyst
VOLUME ["/workspace"]
EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:8765/health', headers={'Host': '127.0.0.1:8765'}))" || exit 1

# The service binds to all interfaces inside the container only. Publish the
# port to loopback on the host (see "Run" above); there is no login.
ENTRYPOINT ["cloud-threat", "--workspace", "/workspace", "--host", "0.0.0.0", "--port", "8765", "--no-browser"]
