#!/bin/sh
set -eu
cd "$(mktemp -d)"
trap 'rm -f requirements.txt package-lock.json check.json; rmdir "$PWD"' EXIT
echo 'requests==2.20.0' > requirements.txt
echo '{"name":"seed","lockfileVersion":2,"packages":{"node_modules/lodash":{"version":"4.17.15"}}}' > package-lock.json
for manifest in requirements.txt package-lock.json; do
    for flags in "--offline --download-offline-databases" "--offline"; do
        status=0
        osv-scanner scan source $flags --no-ignore --format json --output-file check.json --lockfile "$manifest" || status=$?
        # These historical versions have known advisories. Require actual matches.
        test "$status" = 1
        jq -e '.results[0].packages[0].vulnerabilities | length > 0' check.json >/dev/null
    done
done
date +%s > "$HOME/.cache/osv-scalibr/osv-built"
