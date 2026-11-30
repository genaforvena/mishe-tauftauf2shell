#!/usr/bin/env python3
"""Replay CVE-2026-124302 through a real loopback TLS PSGI server."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import resource
import shutil
import socket
import subprocess
import sys
import tarfile
import time

HERE = Path(__file__).resolve().parent
LANE = HERE.parent
SRC = LANE / "src"
EVIDENCE = HERE / "evidence"
RUN = HERE / ".run"
VENDOR = RUN / "vendor"
FIXED_PM = Path("Net-Server-2.018-fixed/lib/Net/Server/Proto/SSLEAY.pm")

PINS = {
    "Net-Server-2.018.tar.gz": "4d6bd1adb0de600d6b44b9a8629b943fe86700b055186791ea397b7cf3a456b3",
    "CVE-2026-124302-r1.patch": "1a97f118131d9a1c98a8950d3f01aa9699ed7f54da39155ccfe0847bbeb0eb64",
}
FIXED_PM_SHA256 = "57ab38c21d68ccde1549ade8b9dd5beb65b7ecfee6dfb378d9c50da25aa890f2"

passed = 0
failed = 0
observations: list[str] = []


def emit(line: str) -> None:
    print(line, flush=True)
    with (EVIDENCE / "run.log").open("a", encoding="utf-8") as out:
        out.write(line + "\n")


def check(name: str, ok: bool, detail: str = "") -> None:
    global passed, failed
    if ok:
        passed += 1
        emit(f"PASS {name}" + (f": {detail}" if detail else ""))
    else:
        failed += 1
        emit(f"FAIL {name}" + (f": {detail}" if detail else ""))


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def command_output(argv: list[str]) -> str:
    return subprocess.run(argv, check=True, capture_output=True, text=True).stdout.strip()


def prepare_vendor() -> None:
    for name, expected in PINS.items():
        path = SRC / name
        if not path.is_file() or sha256(path) != expected:
            raise SystemExit(f"pin mismatch: {path}")
    if VENDOR.exists():
        shutil.rmtree(VENDOR)
    VENDOR.mkdir(parents=True)
    with tarfile.open(SRC / "Net-Server-2.018.tar.gz", "r:gz") as tar:
        tar.extractall(VENDOR, filter="data")
    fixed = VENDOR / "Net-Server-2.018-fixed"
    shutil.copytree(VENDOR / "Net-Server-2.018", fixed)
    subprocess.run(
        ["patch", "--batch", "-d", str(fixed), "-p1", "-i", str(SRC / "CVE-2026-124302-r1.patch")],
        check=True,
        capture_output=True,
        text=True,
    )
    if sha256(fixed / "lib/Net/Server/Proto/SSLEAY.pm") != FIXED_PM_SHA256:
        raise SystemExit("fixed SSLEAY.pm hash mismatch after vendor patch")
    RUN.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(RUN / "key.pem"), "-out", str(RUN / "cert.pem"),
            "-days", "2", "-subj", "/CN=127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def no_core() -> None:
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def run_case(name: str, arm: str, path: str, asan: bool, expectation: str) -> None:
    port = free_port()
    server_log = EVIDENCE / f"{name}.server.log"
    client_out = EVIDENCE / f"{name}.client.out"
    client_err = EVIDENCE / f"{name}.client.err"
    status = EVIDENCE / f"{name}.status.txt"
    env = os.environ.copy()
    env["FRONTIER_ARM"] = arm
    if asan:
        libasan = command_output(["gcc", "-print-file-name=libasan.so"])
        if not Path(libasan).is_file():
            raise SystemExit("GCC libasan.so not found")
        env["LD_PRELOAD"] = libasan
        env["ASAN_OPTIONS"] = "detect_leaks=0:abort_on_error=1:halt_on_error=1"

    with server_log.open("wb") as log:
        server = subprocess.Popen(
            ["perl", str(HERE / "server.pl"), str(port)],
            cwd=LANE,
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
            preexec_fn=no_core,
        )
        ready = False
        for _ in range(100):
            if server.poll() is not None:
                break
            text = server_log.read_text(errors="replace")
            if "Binding to SSLEAY port" in text:
                ready = True
                break
            time.sleep(0.05)
        if not ready:
            server.kill()
            server.wait()
            check(f"{name} ready", False, f"early server rc={server.returncode}")
            return

        client = subprocess.run(
            ["python3", str(HERE / "client.py"), str(port), path],
            cwd=LANE,
            capture_output=True,
            timeout=10,
        )
        client_out.write_bytes(client.stdout)
        client_err.write_bytes(client.stderr)
        if expectation == "crash":
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.terminate()
                server.wait(timeout=5)
        else:
            time.sleep(0.1)
            if server.poll() is None:
                server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()

    text = server_log.read_text(errors="replace")
    enters = re.findall(r"VENDOR_CLOSE_ENTER ptr=(\S+) is_client=1", text)
    returns = re.findall(r"VENDOR_CLOSE_RETURN ptr_after=(\S+)", text)
    asan_report = "ERROR: AddressSanitizer: attempting double-free" in text
    response_ok = client.returncode == 0 and b"x-frontier-stream: yes" in client.stdout.lower()
    status.write_text(
        f"arm={arm} path={path} asan={asan} port={port}\n"
        f"client_rc={client.returncode} server_rc={server.returncode}\n"
        f"close_enters={enters} close_returns={returns} asan_double_free={asan_report}\n",
        encoding="utf-8",
    )
    check(f"{name} loopback response", response_ok, f"client_rc={client.returncode}")
    if expectation == "asan-crash":
        check(f"{name} ASan abort", server.returncode == -6, f"server_rc={server.returncode}")
        check(f"{name} double-free report", asan_report)
        check(f"{name} SSL_free frame", "in SSL_free" in text and "SSLeay.so" in text)
        check(f"{name} same stale pointer twice", len(enters) >= 2 and enters[0] == enters[1], str(enters))
        check(f"{name} pointer retained after first free", len(returns) >= 1 and returns[0] == enters[0], str(returns))
    elif expectation == "plain-crash":
        check(f"{name} plain crash", server.returncode == -11, f"server_rc={server.returncode}")
        check(f"{name} same stale pointer twice", len(enters) >= 2 and enters[0] == enters[1], str(enters))
        check(f"{name} pointer retained after first free", len(returns) >= 1 and returns[0] == enters[0], str(returns))
    else:
        check(f"{name} clean shutdown", server.returncode == 0, f"server_rc={server.returncode}")
        check(f"{name} no ASan report", "ERROR: AddressSanitizer" not in text)
        if path == "/stream":
            check(
                f"{name} patched pointer cleared",
                len(enters) >= 2 and enters[0] != "undef" and enters[1] == "undef"
                and len(returns) >= 1 and returns[0] == "undef",
                f"enters={enters} returns={returns}",
            )
        else:
            check(f"{name} single close only", len(enters) == 1, str(enters))
    observations.append(
        f"{name}: client_rc={client.returncode} server_rc={server.returncode} "
        f"enters={enters} returns={returns} asan_double_free={asan_report}"
    )


def main() -> int:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    (EVIDENCE / "run.log").write_text("", encoding="utf-8")
    prepare_vendor()
    environment = [
        command_output(["perl", "-e", "print $^V"]),
        command_output(["perl", "-MNet::SSLeay", "-e", "print $Net::SSLeay::VERSION"]),
        command_output(["openssl", "version"]),
        command_output(["gcc", "--version"]).splitlines()[0],
        command_output(["uname", "-a"]),
    ]
    (EVIDENCE / "environment.txt").write_text("\n".join(environment) + "\n", encoding="utf-8")
    emit("CVE-2026-124302 Net::Server 2.018 real loopback TLS PSGI replay")
    emit("pins: release tar.gz 4d6bd1ad…, CPANSec patch 1a97f118…, fixed SSLEAY.pm 57ab38c2…")
    run_case("vuln-asan-stream", "vulnerable", "/stream", True, "asan-crash")
    run_case("fixed-asan-stream", "fixed", "/stream", True, "clean")
    run_case("vuln-asan-safe", "vulnerable", "/safe", True, "clean")
    for i in range(1, 4):
        run_case(f"vuln-plain-stream-{i}", "vulnerable", "/stream", False, "plain-crash")
    run_case("fixed-plain-stream", "fixed", "/stream", False, "clean")
    (EVIDENCE / "observations.txt").write_text("\n".join(observations) + "\n", encoding="utf-8")
    emit(f"RUN_ALL_OK {passed} PASS / {failed} FAIL" if failed == 0 else f"RUN_ALL_FAILED {passed} PASS / {failed} FAIL")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
