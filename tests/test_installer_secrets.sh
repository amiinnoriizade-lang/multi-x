#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source <(sed -n '/^escape_ipsec_psk()/,/^}/p' "$ROOT/install.sh")

input='back\slash and "quote"'
expected='back\\slash and \"quote\"'
actual="$(escape_ipsec_psk "$input")"
if [[ "$actual" != "$expected" ]]; then
  printf 'PSK escaping mismatch\nexpected: %s\nactual:   %s\n' "$expected" "$actual" >&2
  exit 1
fi
printf 'IPsec PSK escaping test passed\n'
