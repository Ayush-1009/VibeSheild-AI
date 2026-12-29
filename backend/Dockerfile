FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
RUN --mount=type=cache,target=/root/.cache/pip pip install --only-binary=:all: --upgrade pip==26.3.1
COPY requirements.lock ./
RUN --mount=type=cache,target=/root/.cache/pip pip install --retries 6 --timeout 120 --only-binary=:all: --require-hashes --no-deps -r requirements.lock && pip check && python -c "import kombu.transport.redis"

FROM base AS tests
COPY requirements-test.lock ./
RUN --mount=type=cache,target=/root/.cache/pip pip install --retries 6 --timeout 120 --only-binary=:all: --require-hashes --no-deps -r requirements-test.lock && pip check
COPY . .
CMD ["python","-m","pytest"]

FROM base AS runtime
COPY . .
RUN DJANGO_SECRET_KEY=build-static-only USE_SQLITE_FOR_TESTS=1 python manage.py collectstatic --noinput

EXPOSE 8000
CMD ["python", "serve.py"]
