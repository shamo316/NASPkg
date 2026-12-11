#!/usr/bin/env bash
# Builds libsmb2 6.2 with the PS5 payload SDK toolchain and installs it into
# the SDK, the same way ps5-payload-dev/pacbrew-repo packages it.
# Usage: PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk ./scripts/build-libsmb2.sh
set -euo pipefail

: "${PS5_PAYLOAD_SDK:?set PS5_PAYLOAD_SDK to your SDK folder, e.g. /opt/ps5-payload-sdk}"
VER=6.2

source "${PS5_PAYLOAD_SDK}/toolchain/prospero.sh"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

git clone --depth 1 --branch "libsmb2-${VER}" https://github.com/sahlberg/libsmb2 "$WORK/libsmb2"
cd "$WORK/libsmb2"
${CMAKE} -DCMAKE_BUILD_TYPE=Release -B build -S .
${MAKE} -C build
DESTDIR="${PS5_SYSROOT:-${PS5_PAYLOAD_SDK}/target}" ${MAKE} -C build install
${PS5_CROSS_FIX_ROOT} "${PS5_SYSROOT:-${PS5_PAYLOAD_SDK}/target}${PREFIX}"

echo "libsmb2 ${VER} installed. Check: ${PS5_PAYLOAD_SDK}/bin/prospero-pkg-config libsmb2 --libs"
