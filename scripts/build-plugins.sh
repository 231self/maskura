#!/usr/bin/env bash
set -euo pipefail

ROOT="$(dirname "$0")/.."
python3 "$ROOT/scripts/sqlite-guard.py"
OUT_DIR="$ROOT/target/components"
# WASI preview 1 target: filters are proper WASI reactors, not bare
# wasm32-unknown-unknown modules. The wasi_snapshot_preview1.reactor adapter
# lifts WASI preview1 imports to component-model WASI, so filters can use
# standard WASI interfaces (random, io, environment) when they need them.
TARGET="wasm32-wasip1"
BIN_DIR="$ROOT/target/$TARGET/release"
NO_WASI_TARGET="wasm32-unknown-unknown"
NO_WASI_BIN_DIR="$ROOT/target/$NO_WASI_TARGET/release"

# Keep the adapter aligned with the workspace's Wasmtime major and verify the
# release asset instead of depending on arbitrary Cargo registry cache state.
ADAPTER_VERSION="47.0.0"
ADAPTER_SHA256="cdecdb3d5c06cd7cf585c865c6615dc9463777f0b45b74cc1b42ce630e2788e2"
ADAPTER_URL="https://github.com/bytecodealliance/wasmtime/releases/download/v${ADAPTER_VERSION}/wasi_snapshot_preview1.reactor.wasm"

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d ' ' -f 1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d ' ' -f 1
  else
    echo "ERROR: sha256sum or shasum is required" >&2
    return 1
  fi
}

ADAPTER="${MASKURA_WASI_ADAPTER:-}"
if [ -z "$ADAPTER" ]; then
  ADAPTER_DIR="$ROOT/target/wasi-preview1-adapter-v${ADAPTER_VERSION}"
  ADAPTER="$ADAPTER_DIR/wasi_snapshot_preview1.reactor.wasm"
  mkdir -p "$ADAPTER_DIR"

  if [ ! -f "$ADAPTER" ] || [ "$(sha256_file "$ADAPTER")" != "$ADAPTER_SHA256" ]; then
    ADAPTER_TMP="${ADAPTER}.tmp"
    rm -f "$ADAPTER_TMP"
    curl --fail --location --retry 3 --silent --show-error "$ADAPTER_URL" -o "$ADAPTER_TMP"
    if [ "$(sha256_file "$ADAPTER_TMP")" != "$ADAPTER_SHA256" ]; then
      rm -f "$ADAPTER_TMP"
      echo "ERROR: checksum mismatch for WASI preview1 reactor adapter v${ADAPTER_VERSION}" >&2
      exit 1
    fi
    mv "$ADAPTER_TMP" "$ADAPTER"
  fi
elif [ ! -f "$ADAPTER" ]; then
  echo "ERROR: MASKURA_WASI_ADAPTER does not exist: $ADAPTER" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"

# name|package-name|source-directory
PLUGINS=(
  "noop|maskura-plugin-transform-noop|plugins/transforms/noop"
  "pii-default|maskura-plugin-filter-pii|plugins/filters/pii"
  "email-detect|maskura-plugin-filter-email|plugins/filters/email"
  "ssn-detect|maskura-plugin-filter-ssn|plugins/filters/ssn"
  "card-detect|maskura-plugin-filter-payment-card|plugins/filters/payment-card"
  "envelope-encrypt|maskura-plugin-crypto-envelope|plugins/crypto/envelope"
  "stable-encrypt|maskura-plugin-crypto-deterministic|plugins/crypto/deterministic"
)

for entry in "${PLUGINS[@]}"; do
  IFS='|' read -r name crate source_dir <<< "$entry"
  # Rust crate names use underscores; package names use dashes.
  lib_name="${crate//-/_}"
  echo "=== Building ${crate} (WASI) ==="
  cargo build --locked --release -p "${crate}" --target "${TARGET}"
  wasm-tools component new \
    "${BIN_DIR}/${lib_name}.wasm" \
    --adapt "wasi_snapshot_preview1=${ADAPTER}" \
    -o "${OUT_DIR}/${name}.component.wasm"
  cp "${ROOT}/${source_dir}/plugin.toml" "${OUT_DIR}/${name}.plugin.toml"
  echo "    -> ${OUT_DIR}/${name}.component.wasm (WASI)"
done

# Test components are built for runtime tests but never placed in the production
# auto-load directory.
TEST_OUT_DIR="$ROOT/target/test-components"
mkdir -p "$TEST_OUT_DIR"
cargo build --locked --release -p maskura-test-plugin-transformer --target "$TARGET"
wasm-tools component new \
  "${BIN_DIR}/maskura_test_plugin_transformer.wasm" \
  --adapt "wasi_snapshot_preview1=${ADAPTER}" \
  -o "${TEST_OUT_DIR}/test-transformer.component.wasm"

# Context fixture: exercises `operation` and `config-json` delivery.
cargo build --locked --release -p maskura-test-plugin-transformer-context --target "$TARGET"
wasm-tools component new \
  "${BIN_DIR}/maskura_test_plugin_transformer_context.wasm" \
  --adapt "wasi_snapshot_preview1=${ADAPTER}" \
  -o "${TEST_OUT_DIR}/test-transformer-context.component.wasm"

# Binary reductors receive no host imports. Build this fixture for the bare Wasm
# target and componentize it without a WASI adapter.
cargo build --locked --release -p maskura-test-plugin-binary-reductor --target "$NO_WASI_TARGET"
wasm-tools component new \
  "${NO_WASI_BIN_DIR}/maskura_test_plugin_binary_reductor.wasm" \
  -o "${TEST_OUT_DIR}/test-binary-reductor.component.wasm"

# Object-transformer fixture: no host imports, bare Wasm target.
cargo build --locked --release -p maskura-test-plugin-object-transformer --target "$NO_WASI_TARGET"
wasm-tools component new \
  "${NO_WASI_BIN_DIR}/maskura_test_plugin_object_transformer.wasm" \
  -o "${TEST_OUT_DIR}/test-object-transformer.component.wasm"

# The whole-object encryption plugin is a no-host-import object-transformer:
# build for the bare Wasm target and componentize without a WASI adapter.
echo "=== Building maskura-plugin-crypto-whole-object (object world, no WASI) ==="
cargo build --locked --release -p maskura-plugin-crypto-whole-object --target "$NO_WASI_TARGET"
wasm-tools component new \
  "${NO_WASI_BIN_DIR}/maskura_plugin_crypto_whole_object.wasm" \
  -o "${OUT_DIR}/whole-object-encrypt.component.wasm"
cp "plugins/crypto/whole-object-encrypt/plugin.toml" "${OUT_DIR}/whole-object-encrypt.plugin.toml"
echo "    -> ${OUT_DIR}/whole-object-encrypt.component.wasm (object world)"

echo "=== All plugin and runtime test components built ==="
