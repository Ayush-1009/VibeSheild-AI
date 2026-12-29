FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
RUN --mount=type=cache,target=/root/.cache/pip pip install --only-binary=:all: --upgrade pip==26.3.1
RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 && rm -rf /var/lib/apt/lists/*
COPY requirements.lock ./
RUN --mount=type=cache,target=/root/.cache/pip sed -n '/^torch==/,/[^\\]$/p' requirements.lock > /tmp/torch.lock && pip install --retries 6 --timeout 120 --only-binary=:all: --require-hashes --no-deps --index-url https://download.pytorch.org/whl/cpu -r /tmp/torch.lock
RUN --mount=type=cache,target=/root/.cache/pip pip install --retries 6 --timeout 120 --only-binary=:all: --require-hashes --no-deps -r requirements.lock && pip check

FROM base AS tests
COPY requirements-test.lock ./
RUN --mount=type=cache,target=/root/.cache/pip pip install --retries 6 --timeout 120 --only-binary=:all: --require-hashes --no-deps -r requirements-test.lock && pip check
COPY . .
CMD ["python","-m","pytest"]

FROM base AS runtime
COPY . .

EXPOSE 8001
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8001"]
