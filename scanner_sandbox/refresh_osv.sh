#!/bin/sh
# Only this service accesses the network. It has no source code or Docker socket.
set -eu
cache="$HOME/.cache/osv-scalibr"
while :; do
    built=$(cat "$cache/osv-built" || echo 0)
    if [ "$(( $(date +%s) - built ))" -ge 86400 ]; then
        stage=$(mktemp -d "$cache/stage.XXXXXX")
        if HOME="$stage" sh /usr/local/bin/seed_osv.sh; then
            for db in PyPI/all.zip npm/all.zip osv-built; do
                mv "$stage/.cache/osv-scalibr/$db" "$cache/$db"
            done
        else
            echo "OSV refresh failed. Keeping previous databases." >&2
        fi
        rm -rf "$stage"
    fi
    sleep 3600
done
