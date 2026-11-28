#!/bin/sh
# Loopback-only replay for CVE-2026-137702 (see reports/exim2shell-cve-2026-137702.md)
# Run from lab/frontier/exim2shell/ after provisioning the pinned tarballs into src/.
set -e
ROOT=$(pwd)

for V in 4.100.1 4.100.2; do
  (cd src && sha256sum -c "$ROOT/repro137702/SHA256SUMS")
  if [ ! -d "src/exim-$V" ]; then
    (cd src && tar xzf "exim-$V.tar.gz")
  fi
  cp "repro137702/configure.$V" "build-$V/configure"
  sudo chown root:root "build-$V/configure"
  sudo chmod 0644 "build-$V/configure"
  cp "repro137702/Local.Makefile.$V" "src/exim-$V/Local/Makefile"
  make -j4 -C "src/exim-$V"
done

ASAN_OPTIONS="log_path=$ROOT/build-4.100.1/asan-report:detect_leaks=0" \
  src/exim-4.100.1/build-Linux-x86_64/exim -bd -oX 25271
ASAN_OPTIONS="log_path=$ROOT/build-4.100.2/asan-report:detect_leaks=0" \
  src/exim-4.100.2/build-Linux-x86_64/exim -bd -oX 25272

python3 rfc2047_trigger.py 25271 expanderr 16000
python3 rfc2047_trigger.py 25272 expanderr 16000
python3 rfc2047_trigger.py 25271 plain

echo "vulnerable ASan reports:"; ls -l build-4.100.1/asan-report.* || true
echo "fixed ASan reports:"; ls -l build-4.100.2/asan-report.* || true
echo "listeners:"; ss -ltn | grep -E ':(25271|25272)'
