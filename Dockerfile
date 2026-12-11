# PhishGate and its model server in one image. Run it with docker-compose.yml, which gives the
# container no network at all. The build needs network (base images, PyPI); the running container has none.
#
#   docker compose build
#   docker compose up -d
#
# Model weights are not in the image. They are mounted read-only from the host's Ollama model
# store and checked against bom.yaml every time the container starts.

FROM ollama/ollama:0.40.21 AS ollama

FROM python:3.14-slim

# The model server: the binary and its runtime libraries, taken from the official image.
COPY --from=ollama /usr/bin/ollama /usr/bin/ollama
COPY --from=ollama /usr/lib/ollama /usr/lib/ollama

RUN useradd --create-home --uid 10001 phishgate
WORKDIR /app

# Dependencies first: every package pinned to a version and a SHA-256 (proposal section 3).
COPY requirements.lock ./
RUN pip install --no-cache-dir --require-hashes -r requirements.lock

COPY bom.yaml ./
COPY phishgate ./phishgate
COPY scripts ./scripts
COPY data ./data
RUN mkdir -p /app/workspace /models /cases && chown -R phishgate:phishgate /app

USER phishgate
ENV OLLAMA_MODELS=/models \
    OLLAMA_HOST=127.0.0.1:11434 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

ENTRYPOINT ["python", "scripts/container_start.py"]
