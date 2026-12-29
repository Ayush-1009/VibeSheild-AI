#!/usr/bin/env sh
set -eu

# VibeShield AI ephemeral sandbox entrypoint.
# Expected mounts:
#   /target  (read-only)  - untrusted repository or extracted zip directory
#   /output  (read-write) - writable JSON output directory

TARGET_DIR="${TARGET_DIR:-/target}"
OUTPUT_DIR="${OUTPUT_DIR:-/output}"

mkdir -p "$OUTPUT_DIR"

echo "[vibeshield-sandbox] Running Semgrep CE (custom rules)..."
semgrep scan \
  --config /rules/vibecode_custom.yaml \
  --metrics=off \
  --no-git-ignore \
  --json \
  --output "$OUTPUT_DIR/semgrep.json" \
  "$TARGET_DIR"

echo "[vibeshield-sandbox] Running Gitleaks..."
gitleaks detect \
  --source "$TARGET_DIR" \
  --no-git \
  --report-format json \
  --report-path "$OUTPUT_DIR/gitleaks.json" \
  --redact \
  --exit-code 0

echo "[vibeshield-sandbox] Running OSV-Scanner (offline lockfile check)..."
cache="$HOME/.cache/osv-scalibr"
built=$(cat "$cache/osv-built")
test -s "$cache/npm/all.zip"
test -s "$cache/PyPI/all.zip"
if [ "$(( $(date +%s) - built ))" -gt 604800 ]; then
  echo "Offline database expired. Refresh scanner image." >&2
  exit 2
fi
status=0
osv-scanner scan source \
  --recursive \
  --offline \
  --no-ignore \
  --format json \
  --output-file "$OUTPUT_DIR/osv.json" \
  "$TARGET_DIR" || status=$?
case "$status" in
  0) ;;
  1) jq -e '.results | length > 0' "$OUTPUT_DIR/osv.json" >/dev/null ;;
  128) # OSV found no supported package sources
    echo '{"results":[],"no_package_sources":true}' > "$OUTPUT_DIR/osv.json" ;;
  *) echo "OSV failed ($status)" >&2; exit 2 ;;
esac
jq -e '(.results | type == "array") and (.errors == [])' "$OUTPUT_DIR/semgrep.json" >/dev/null
jq -e 'type == "array"' "$OUTPUT_DIR/gitleaks.json" >/dev/null
jq -e '.results | type == "array"' "$OUTPUT_DIR/osv.json" >/dev/null

echo "[vibeshield-sandbox] Completed."
