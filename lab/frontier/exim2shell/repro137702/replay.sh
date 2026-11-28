#!/bin/sh
# Loopback-only replay for CVE-2026-137702 (see reports/exim2shell-cve-2026-137702.md)
# Run from lab/frontier/exim2shell/ after provisioning the pinned tarballs into src/.
# ROOT, ports and the config templates are rendered at replay time, so a clean
# checkout at any path works without editing tracked files.
set -e
ROOT=$(pwd)
PORT_VULN=${PORT_VULN:-25271}
PORT_FIXED=${PORT_FIXED:-25272}

render() {
  sed -e "s|@ROOT@|$ROOT|g" \
      -e "s|@PORT_VULN@|$PORT_VULN|g" \
      -e "s|@PORT_FIXED@|$PORT_FIXED|g" "$1" > "$2"
}

for V in 4.100.1 4.100.2; do
  (cd src && sha256sum -c "$ROOT/repro137702/SHA256SUMS")
  if [ ! -d "src/exim-$V" ]; then
    (cd src && tar xzf "exim-$V.tar.gz")
  fi
  mkdir -p "build-$V" "src/exim-$V/Local"
  render "repro137702/configure.$V" "build-$V/configure"
  sudo chown root:root "build-$V/configure"
  sudo chmod 0644 "build-$V/configure"
  render "repro137702/Local.Makefile.$V" "src/exim-$V/Local/Makefile"
  make -j4 -C "src/exim-$V"
done

if [ ! -f certs/cert.pem ] || [ ! -f certs/key.pem ]; then
  mkdir -p certs
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -keyout certs/key.pem -out certs/cert.pem >/dev/null 2>&1
fi

ASAN_OPTIONS="log_path=$ROOT/build-4.100.1/asan-report:detect_leaks=0" \
  src/exim-4.100.1/build-Linux-x86_64/exim -bd -oX "$PORT_VULN"
ASAN_OPTIONS="log_path=$ROOT/build-4.100.2/asan-report:detect_leaks=0" \
  src/exim-4.100.2/build-Linux-x86_64/exim -bd -oX "$PORT_FIXED"

python3 rfc2047_trigger.py "$PORT_VULN" expanderr 16000
python3 rfc2047_trigger.py "$PORT_FIXED" expanderr 16000
python3 rfc2047_trigger.py "$PORT_VULN" plain

echo "vulnerable ASan reports:"; ls -l build-4.100.1/asan-report.* || true
echo "fixed ASan reports:"; ls -l build-4.100.2/asan-report.* || true
echo "listeners:"; ss -ltn | grep -E ":($PORT_VULN|$PORT_FIXED)"
