#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLUGIN_DIR="${HOME}/.gemini/config/plugins/agy-guardian"

cd "${SCRIPT_DIR}"
cargo build --release --offline
chmod 0755 "${SCRIPT_DIR}/scripts/run.sh"

mkdir -p "${PLUGIN_DIR}/bin" "${PLUGIN_DIR}/assets" "${PLUGIN_DIR}/scripts" "${PLUGIN_DIR}/skills/agy-guardian"

cp -f "${SCRIPT_DIR}/target/release/agy-guardian" "${PLUGIN_DIR}/bin/agy-guardian"
chmod 0755 "${PLUGIN_DIR}/bin/agy-guardian"

cp -f "${SCRIPT_DIR}/plugin.json" "${PLUGIN_DIR}/plugin.json"
cp -f "${SCRIPT_DIR}/hooks.json" "${PLUGIN_DIR}/hooks.json"
cp -f "${SCRIPT_DIR}/README.md" "${PLUGIN_DIR}/README.md"
cp -f "${SCRIPT_DIR}/config.example.toml" "${PLUGIN_DIR}/config.example.toml"
cp -f "${SCRIPT_DIR}/assets/logo.svg" "${PLUGIN_DIR}/assets/logo.svg"
cp -f "${SCRIPT_DIR}/scripts/run.sh" "${PLUGIN_DIR}/scripts/run.sh"
chmod 0755 "${PLUGIN_DIR}/scripts/run.sh"
cp -f "${SCRIPT_DIR}/skills/agy-guardian/SKILL.md" "${PLUGIN_DIR}/skills/agy-guardian/SKILL.md"

echo "Installed agy-guardian plugin bundle to ${PLUGIN_DIR}"
