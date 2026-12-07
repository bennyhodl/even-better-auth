#!/usr/bin/env bash
# Builds the WASM server into parity/pkg for the shim.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
profile="${PARITY_PROFILE:-dev}"
cargo build --manifest-path "$root/Cargo.toml" -p better-auth-wasm --target wasm32-unknown-unknown --profile "$profile"
target_dir="$(cargo metadata --manifest-path "$root/Cargo.toml" --format-version 1 --no-deps | python3 -c 'import json,sys;print(json.load(sys.stdin)["target_directory"])')"
dir="$profile"; [ "$profile" = dev ] && dir=debug
# The CLI must match the wasm-bindgen crate version exactly.
want="$(grep -A1 '^name = "wasm-bindgen"$' "$root/Cargo.lock" | sed -n 's/^version = "\(.*\)"$/\1/p')"
bindgen=""
for candidate in "${WASM_BINDGEN:-}" "$HOME/.cargo/bin/wasm-bindgen" "$(command -v wasm-bindgen || true)"; do
	if [ -n "$candidate" ] && [ -x "$candidate" ] && [ "$("$candidate" --version | awk '{print $2}')" = "$want" ]; then
		bindgen="$candidate"
		break
	fi
done
if [ -z "$bindgen" ]; then
	echo "wasm-bindgen $want not found; run: cargo install wasm-bindgen-cli --version $want --locked" >&2
	exit 1
fi
"$bindgen" --target web --out-dir "$root/parity/pkg" "$target_dir/wasm32-unknown-unknown/$dir/better_auth_wasm.wasm"
