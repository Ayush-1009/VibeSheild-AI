# Rebuild both upstream releases with a patched Go standard library.
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS tools
ARG TARGETARCH
RUN python -c "import urllib.request; urllib.request.urlretrieve('https://go.dev/dl/go1.27.5.linux-$TARGETARCH.tar.gz','/tmp/go.tgz')" \
    && case "$TARGETARCH" in \
      amd64) SHA=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91 ;; \
      arm64) SHA=6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb ;; \
      *) exit 1 ;; esac \
    && echo "$SHA  /tmp/go.tgz" | sha256sum -c - \
    && tar -C /usr/local -xzf /tmp/go.tgz
ENV PATH=/usr/local/go/bin:$PATH CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org GOMAXPROCS=4
WORKDIR /build
# Download authenticated modules through the Go checksum database.
RUN --mount=type=cache,target=/root/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go mod download github.com/zricethezav/gitleaks/v8@v8.30.1 \
    && cp -R /root/go/pkg/mod/github.com/zricethezav/gitleaks/v8@v8.30.1 ./gitleaks \
    && cd gitleaks && chmod u+w go.mod go.sum \
    && go get golang.org/x/crypto@v0.62.0 golang.org/x/sys@v0.51.0 golang.org/x/text@v0.45.0 \
        github.com/klauspost/compress@v1.21.0 github.com/ulikunitz/xz@v0.5.18 github.com/nwaples/rardecode/v2@v2.4.7 \
    && go build -trimpath -ldflags="-s -w -X github.com/zricethezav/gitleaks/v8/version.Version=8.30.1" -o /out/gitleaks . \
    && go mod verify
RUN --mount=type=cache,target=/root/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go mod download github.com/google/osv-scanner/v2@v2.8.1 \
    && cd /root/go/pkg/mod/github.com/google/osv-scanner/v2@v2.8.1 \
    && go build -mod=readonly -trimpath -ldflags="-s -w" -o /out/osv-scanner ./cmd/osv-scanner \
    && go mod verify

# Ephemeral --network none Linux scanner container for untrusted user code
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0

RUN apt-get update && apt-get install -y --no-install-recommends jq && rm -rf /var/lib/apt/lists/*
# Install Semgrep CE (offline rules bundled in /rules)
COPY requirements.lock /tmp/requirements.lock
RUN pip install --upgrade pip==26.3.1 && pip install --only-binary=:all: --require-hashes --no-deps -r /tmp/requirements.lock && pip check

COPY --from=tools /out/ /usr/local/bin/
# Non-root execution user
RUN useradd --create-home --shell /usr/sbin/nologin scanner
USER scanner

# Seed only synthetic manifests. Customer scans always run without networking.
ENV HOME=/home/scanner
ARG OSV_REFRESH=initial
COPY seed_osv.sh /usr/local/bin/seed_osv.sh
RUN echo "$OSV_REFRESH" && sh /usr/local/bin/seed_osv.sh
COPY rules/ /rules/
COPY --chmod=755 run_scan.sh refresh_osv.sh /usr/local/bin/
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/run_scan.sh"]
