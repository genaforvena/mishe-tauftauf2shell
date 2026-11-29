#!/bin/sh
# Replay the dltv2descsize2shell lane. Real daemon + local FIFO only;
# the unused TCP listener is bound to 127.0.0.1 and /tmp is private.
set -eu
cd "$(dirname "$0")"
mkdir -p evidence run

VULN=dlt-daemon-0da032b103706962067bd75120734cca2bb729d1
FIXED=dlt-daemon-9e227d505a7d94527325bf3c762c60ded1bd3ec8
[ -d "src/$VULN" ] || tar -xzf src/vuln-0da032b1.tar.gz -C src
[ -d "src/$FIXED" ] || tar -xzf src/fixed-9e227d50.tar.gz -C src
sha256sum -c PINS.sha256
python3 -m py_compile sendwire.py run_case.py gdb_probe.py

common="-DWITH_DLT_TESTS=OFF -DWITH_DLT_EXAMPLES=OFF -DWITH_DLT_CONSOLE=OFF -DWITH_DLT_DBUS=OFF -DWITH_EXTENDED_FILTERING=OFF -DWITH_DLT_USE_IPv6=OFF -DDLT_IPC=FIFO -DCMAKE_BUILD_TYPE=Debug"
build() {
  name=$1
  source=$2
  shift 2
  cmake -S "$source" -B "build-$name" $common "$@" > "evidence/build-$name.log" 2>&1
  cmake --build "build-$name" --target dlt-daemon -j4 >> "evidence/build-$name.log" 2>&1
}

build vuln-asan "src/$VULN" -DWITH_DLT_DEBUGGERS=ON
build fixed-asan "src/$FIXED" -DWITH_DLT_DEBUGGERS=ON
build vuln-plain "src/$VULN" -DWITH_DLT_DEBUGGERS=OFF -DCMAKE_C_FLAGS="-g3 -O0 -fno-omit-frame-pointer"
build fixed-plain "src/$FIXED" -DWITH_DLT_DEBUGGERS=OFF -DCMAKE_C_FLAGS="-g3 -O0 -fno-omit-frame-pointer"
build vuln-nossp "src/$VULN" -DWITH_DLT_DEBUGGERS=OFF -DCMAKE_C_FLAGS="-g3 -O0 -fno-omit-frame-pointer -fno-stack-protector"
if cmp -s "src/$VULN/src/shared/dlt_common.c" "src/$FIXED/src/shared/dlt_common.c"; then
  echo IDENTICAL > evidence/source-compare.txt
else
  echo DIFFERENT > evidence/source-compare.txt
  exit 1
fi

python3 run_case.py build-vuln-asan/src/daemon/dlt-daemon asan-vuln-attack --length 512
python3 run_case.py build-vuln-asan/src/daemon/dlt-daemon asan-vuln-safe --length 256
python3 run_case.py build-fixed-asan/src/daemon/dlt-daemon asan-fixed-attack --length 512
python3 run_case.py build-fixed-asan/src/daemon/dlt-daemon asan-fixed-safe --length 256
python3 run_case.py build-vuln-plain/src/daemon/dlt-daemon plain-vuln-attack --length 512
python3 run_case.py build-vuln-plain/src/daemon/dlt-daemon plain-vuln-safe --length 256
python3 run_case.py build-vuln-plain/src/daemon/dlt-daemon plain-ssp-attack --length 1024
python3 run_case.py build-fixed-plain/src/daemon/dlt-daemon plain-fixed-attack --length 512
python3 run_case.py build-fixed-plain/src/daemon/dlt-daemon plain-fixed-long --length 1024
python3 run_case.py build-vuln-nossp/src/daemon/dlt-daemon plain-nossp-attack --length 1024
python3 gdb_probe.py > evidence/gdb-console.out

pass=0
fail=0
expect() {
  desc=$1; file=$2; pattern=$3
  if grep -Fq "$pattern" "$file"; then
    pass=$((pass + 1)); echo "PASS $desc"
  else
    fail=$((fail + 1)); echo "FAIL $desc (missing: $pattern)"
  fi
}
expect_not() {
  desc=$1; file=$2; pattern=$3
  if grep -Fq "$pattern" "$file"; then
    fail=$((fail + 1)); echo "FAIL $desc (unexpected: $pattern)"
  else
    pass=$((pass + 1)); echo "PASS $desc"
  fi
}

expect "vulnerable ASan stack overflow" evidence/asan-vuln-attack.out "AddressSanitizer: stack-buffer-overflow"
expect "vulnerable ASan WRITE-512" evidence/asan-vuln-attack.out "WRITE of size 512"
expect "real register-application frame" evidence/asan-vuln-attack.out "dlt_daemon_process_user_message_register_application"
expect "257-byte description object" evidence/asan-vuln-attack.out "'description' (line 3945)"
expect "chosen 512-byte description sent" evidence/asan-vuln-attack.send.out "desc_len=512"
expect "loopback-only listener" evidence/asan-vuln-attack.out "Listening on ip 127.0.0.1"
expect_not "safe 256 clean under ASan" evidence/asan-vuln-safe.out "AddressSanitizer"
expect "safe input reached real consumer" evidence/asan-vuln-safe.out "ApplicationID 'TAUF' registered"
expect_not "fixed 512 clean under ASan" evidence/asan-fixed-attack.out "AddressSanitizer"
expect "fixed cap observed" evidence/asan-fixed-attack.out "Application description exceeds limit"
expect_not "fixed 256 clean under ASan" evidence/asan-fixed-safe.out "AddressSanitizer"
expect "fixed safe input consumed" evidence/asan-fixed-safe.out "ApplicationID 'TAUF' registered"
expect "default SSP build rejects overwritten canary" evidence/plain-ssp-attack.out "stack smashing detected"
expect_not "fixed 1024 has no sanitizer fault" evidence/plain-fixed-long.out "AddressSanitizer"
expect "fixed 1024 cap observed" evidence/plain-fixed-long.out "Application description exceeds limit"
expect "GDB chosen bytes past description" evidence/gdb-chosen.out "DESC_CHOSEN"
expect "GDB chosen adjacent object bytes" evidence/gdb-chosen.out "ADJACENT_LOCAL_STR"
expect "GDB chosen saved RIP" evidence/gdb-chosen.out "0x4444444444444444"
expect "GDB observed real handler" evidence/gdb-chosen.out "dlt_daemon_process_user_message_register_application"
expect "common sink byte-identical" evidence/source-compare.txt "IDENTICAL"

if [ "$fail" -eq 0 ]; then
  echo "RUN_ALL_OK $pass/0"
else
  echo "RUN_FAILED $pass/$fail"
fi
[ "$fail" -eq 0 ]
