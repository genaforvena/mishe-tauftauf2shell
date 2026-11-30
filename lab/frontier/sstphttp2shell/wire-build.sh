#!/bin/sh
# Build the REAL sstpc client from pinned vulnerable / fixed source trees,
# with ASan, plus a loopback-only self-signed certificate. No external traffic.
set -e
cd "$(dirname "$0")"
mkdir -p work evidence
ROOT=$(pwd)

for variant in vuln fixed; do
  D="work/wire-$variant"
  rm -rf "$D"; mkdir -p "$D"
  if [ "$variant" = vuln ]; then
    TAR=sstp-client-1.0.20-dd243124.tar.gz
  else
    TAR=sstp-client-fix-289866a4.tar.gz
  fi
  tar -xzf "$TAR" -C "$D"
  (cd "$D" && autoreconf -fi > "$ROOT/evidence/wire-autoreconf-$variant.log" 2>&1
   ./configure --disable-ppp-plugin --prefix="$ROOT/work/inst-$variant" \
     CFLAGS='-fsanitize=address -g -O0 -fno-omit-frame-pointer' \
     LDFLAGS='-fsanitize=address' \
     > "$ROOT/evidence/wire-configure-$variant.log" 2>&1
   make -j4 > "$ROOT/evidence/wire-make-$variant.log" 2>&1)
  test -x "$D/src/sstpc"
done

openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout work/wire-key.pem -out work/wire-cert.pem \
  -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
  -days 1 >/dev/null 2>&1
mkdir -p work/privdir
echo "WIRE_BUILD_OK vuln=work/wire-vuln/src/sstpc fixed=work/wire-fixed/src/sstpc cert=work/wire-cert.pem"
