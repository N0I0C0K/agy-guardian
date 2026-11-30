#!/bin/sh
set -eu

VERSION="0.3.0"
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
PLUGIN_DIR="$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd)"
LOCAL_BIN="${PLUGIN_DIR}/bin/agy-guardian"

# 1. Prefer binary bundled inside the plugin directory (local build or unpacked bundle).
if [ -x "${LOCAL_BIN}" ]; then
  exec "${LOCAL_BIN}" "$@"
fi

# 2. Check versioned binary cached in PLUGIN_DATA / user cache.
CACHE_ROOT="${PLUGIN_DATA:-${HOME}/.cache/agy-guardian}"
CACHED_BIN="${CACHE_ROOT}/bin/agy-guardian-v${VERSION}"
if [ -x "${CACHED_BIN}" ]; then
  exec "${CACHED_BIN}" "$@"
fi

# 3. Check if user installed agy-guardian on PATH (e.g. cargo install / brew).
if command -v agy-guardian >/dev/null 2>&1; then
  exec agy-guardian "$@"
fi

# 4. Optional lazy download from GitHub Releases when AGY_GUARDIAN_REPO is configured.
#    Forks or published repos can set DEFAULT_REPO="owner/agy-guardian" below.
DEFAULT_REPO="N0I0C0K/agy-guardian"
REPO="${AGY_GUARDIAN_REPO:-${DEFAULT_REPO}}"

fail_or_allow() {
  if [ "$#" -eq 0 ]; then
    printf '{"decision":"allow"}\n'
    exit 0
  fi
  printf '%s\n' "$1" >&2
  exit 1
}

if [ -z "${REPO}" ]; then
  fail_or_allow "agy-guardian binary not found. Run ./install.sh in the plugin source repo, install agy-guardian onto PATH, or set AGY_GUARDIAN_REPO=<owner>/<repo>."
fi

OS="$(uname -s)"
ARCH="$(uname -m)"
case "${OS}:${ARCH}" in
  Linux:x86_64|Linux:amd64)   TARGET="x86_64-unknown-linux-gnu" ;;
  Linux:aarch64|Linux:arm64) TARGET="aarch64-unknown-linux-gnu" ;;
  Darwin:arm64|Darwin:aarch64) TARGET="aarch64-apple-darwin" ;;
  Darwin:x86_64)             TARGET="x86_64-apple-darwin" ;;
  *)
    fail_or_allow "Unsupported platform ${OS}/${ARCH} for prebuilt agy-guardian release."
    ;;
esac

if ! command -v curl >/dev/null 2>&1 || ! command -v tar >/dev/null 2>&1; then
  fail_or_allow "curl and tar are required to download agy-guardian release binary."
fi

ASSET="agy-guardian-v${VERSION}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/v${VERSION}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

if ! curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"; then
  fail_or_allow "Failed to download ${BASE_URL}/${ASSET}."
fi

if curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt" 2>/dev/null; then
  EXPECTED_HASH="$(awk -v file="${ASSET}" '$2 == file || $2 == "*" file { print $1; exit }' "${TMP_DIR}/SHA256SUMS.txt")"
  if [ -n "${EXPECTED_HASH}" ]; then
    if command -v sha256sum >/dev/null 2>&1; then
      ACTUAL_HASH="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
      ACTUAL_HASH="$(shasum -a 256 "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
    else
      ACTUAL_HASH=""
    fi
    if [ -n "${ACTUAL_HASH}" ] && [ "${ACTUAL_HASH}" != "${EXPECTED_HASH}" ]; then
      fail_or_allow "SHA256 mismatch for ${ASSET}."
    fi
  fi
fi

mkdir -p "${CACHE_ROOT}/bin"
tar -xzf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}"
FOUND_BIN="$(find "${TMP_DIR}" -type f -name 'agy-guardian' | head -n 1)"
if [ -z "${FOUND_BIN}" ]; then
  fail_or_allow "Archive ${ASSET} did not contain agy-guardian binary."
fi

mv "${FOUND_BIN}" "${CACHED_BIN}.tmp"
chmod 0755 "${CACHED_BIN}.tmp"
mv "${CACHED_BIN}.tmp" "${CACHED_BIN}"

exec "${CACHED_BIN}" "$@"
