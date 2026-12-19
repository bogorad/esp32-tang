#!/usr/bin/env bash
# Install mbedTLS and its bundled TF-PSA-Crypto. A local source tree must
# contain the generated files and submodules from the release archive.

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 <mbedtls-source-dir-or-4.1.1> <install-prefix>" >&2
  exit 2
fi

version=4.1.1
if [[ $1 != "$version" && ! -f $1/CMakeLists.txt ]]; then
  echo "$0: expected version $version or an mbedTLS source directory" >&2
  exit 2
fi

work=$(mktemp -d) || exit 1
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

source_dir="$work/mbedtls"
mkdir -- "$source_dir" || exit 1
if [[ $1 == "$version" ]]; then
  archive="mbedtls-$version.tar.bz2"
  sha256=3359a349e23db3d5536fcee032ae7b2ecbfc08972fab643089b5cbf2a375c98c
  curl --fail --silent --show-error --location \
    --output "$work/$archive" \
    "https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-$version/$archive" || exit 1
  (cd "$work" && sha256sum --check <<<"$sha256  $archive") || exit 1
  tar -xjf "$work/$archive" -C "$source_dir" --strip-components=1 || exit 1
else
  cp -R -- "$1/." "$source_dir" || exit 1
fi

# Set these in the installed public header as well as in the library build.
config="$source_dir/tf-psa-crypto/include/psa/crypto_config.h"
awk '
  /^\/\/#define MBEDTLS_THREADING_(C|PTHREAD)$/ { sub(/^\/\//, "") }
  /^#define MBEDTLS_THREADING_C$/ { threading = 1 }
  /^#define MBEDTLS_THREADING_PTHREAD$/ { pthread = 1 }
  { print }
  END { if (!threading || !pthread) exit 1 }
' "$config" > "$work/crypto_config.h" || {
  echo "$0: could not enable pthread support in $config" >&2
  exit 1
}
mv -- "$work/crypto_config.h" "$config" || exit 1

# The release ships generated sources. Build only the libraries.
cmake -S "$source_dir" -B "$work/build" \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$2" \
  -DCMAKE_DISABLE_FIND_PACKAGE_Python3=ON \
  -DENABLE_PROGRAMS=OFF -DENABLE_TESTING=OFF -DGEN_FILES=OFF \
  -DLINK_WITH_PTHREAD=ON || exit 1
cmake --build "$work/build" --parallel "$(nproc)" || exit 1
cmake --install "$work/build"
