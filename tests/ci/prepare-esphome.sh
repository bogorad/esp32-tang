#!/usr/bin/env bash
# Stage the configs and public test fixtures under the Docker /config mount.

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 <config-directory>" >&2
  exit 2
fi

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd) || exit 1
dest="$1/esphome-tang"
mkdir -p -- "$dest/ci" || exit 1
cp -- "$root/esphome-tang/esp32tang-unattended.yaml" "$dest/" || exit 1
cp -- "$root/esphome-tang/ci/unattended.yaml" "$dest/ci/" || exit 1
cp -- "$root/esphome-tang/secrets.sample.yaml" "$dest/secrets.yaml" || exit 1

secrets=$(<"$dest/secrets.yaml") || exit 1
secrets=${secrets/'api_key: "REPLACE_ME"'/'api_key: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="'}
secrets=${secrets/REPLACE_WITH_64_HEX_CHARS/000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f}
secrets=${secrets//REPLACE_ME/ci-placeholder}
printf '%s\n' "$secrets" > "$dest/secrets.yaml"
