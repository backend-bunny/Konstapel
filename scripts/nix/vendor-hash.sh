#!/usr/bin/env sh
# Checks that the vendorHash in flake.nix matches go.sum.
#
#   scripts/nix/vendor-hash.sh          exit 1 and print the new hash on a mismatch
#   scripts/nix/vendor-hash.sh --write  also write the new hash into flake.nix
#
# On a mismatch the new hash is the last line on stdout, so CI can read it.
set -eu
cd "$(dirname "$0")/../.."

mode=${1:-}

if out=$(nix --extra-experimental-features 'nix-command flakes' \
  build --no-link -L '.#konstapel.goModules' 2>&1); then
  echo "flake.nix vendorHash matches go.sum"
  exit 0
fi

got=$(printf '%s\n' "$out" | sed -n 's/^ *got: *\(sha256-[A-Za-z0-9+/]\{43\}=\) *$/\1/p' | tail -n 1)
if [ -z "$got" ]; then
  printf '%s\n' "$out" >&2
  echo "nix build failed for a reason other than a vendorHash mismatch" >&2
  exit 2
fi

if [ "$mode" = "--write" ]; then
  sed -i "s|vendorHash = \"sha256-[A-Za-z0-9+/]*=\";|vendorHash = \"$got\";|" flake.nix
  echo "updated flake.nix vendorHash" >&2
  echo "$got"
  exit 0
fi

echo "flake.nix vendorHash does not match go.sum. Run scripts/nix/vendor-hash.sh --write." >&2
echo "$got"
exit 1
