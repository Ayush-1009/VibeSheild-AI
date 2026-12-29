FROM pgvector/pgvector:pg16@sha256:e6d8e5e37ceb25639628e11ca011b90ff6f2b7beb9c2698b2575f3b0038a4c30
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --only-upgrade \
    libc-bin libc-l10n libc6 libzstd1 locales login.defs passwd zstd libxml2 \
    && DEBIAN_FRONTEND=noninteractive apt-get purge -y --auto-remove \
    dirmngr gnupg gnupg-l10n gpg gpg-agent gpgconf gpgsm \
    && rm -rf /var/lib/apt/lists/*
