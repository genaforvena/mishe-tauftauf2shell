#!/bin/sh
# Builds vulnerable and fixed variants of the verbatim pinned function.
set -e
cd "$(dirname "$0")"
mkdir -p bin work evidence
python3 genfn.py > evidence/gen.log 2>&1
cat evidence/gen.log
cc -g -O0 -fno-omit-frame-pointer -fsanitize=address -I. harness.c -o bin/vuln-gcc-asan
cc -g -O0 -fno-omit-frame-pointer -I. harness.c -o bin/vuln-gcc-plain
cc -g -O0 -fno-omit-frame-pointer -fsanitize=address -DFIXED -I. harness.c -o bin/fixed-gcc-asan
cc -g -O0 -fno-omit-frame-pointer -DFIXED -I. harness.c -o bin/fixed-gcc-plain
if command -v clang >/dev/null 2>&1; then
  clang -g -O0 -fno-omit-frame-pointer -fsanitize=address -I. harness.c -o bin/vuln-clang-asan
  clang -g -O0 -fno-omit-frame-pointer -fsanitize=address -DFIXED -I. harness.c -o bin/fixed-clang-asan
  echo "BUILD_OK cc=gcc clang=present"
else
  echo "BUILD_OK cc=gcc clang=absent"
fi
