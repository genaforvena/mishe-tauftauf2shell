#!/usr/bin/env python3
"""One loopback replay of the command-sink client, with a unique /tmp target.

Uses the pinned harness/server.py unchanged. The benign command target is a
fresh unique path chosen here; its existence is checked after the client
exits and recorded as a stable token in <name>.cmd.out. No path, port or PID
enters the stable evidence token set.
"""

import os
import pathlib
import socket
import subprocess
import sys
import uuid

ROOT = pathlib.Path(__file__).resolve().parent.parent
SERVER = ROOT / "harness" / "server.py"


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def main():
    client, name = sys.argv[1], sys.argv[2]
    port = str(free_port())
    path = os.path.join("/tmp", "nm2shell-cmd-" + uuid.uuid4().hex)
    if os.path.exists(path):
        print("CMD_PATH_COLLISION")
        return 2
    env = os.environ.copy()
    env.update(
        NMBS_PORT=port,
        NMBS_COUNT=os.environ.get("NMBS_COUNT", "250"),
        NMBS_BYTE=os.environ.get("NMBS_BYTE", "0x41"),
        NMBS_MEM_HEX=os.environ.get("NMBS_MEM_HEX", ""),
        NMBS_CMD_PATH=path,
    )
    srv = subprocess.Popen(
        [sys.executable, str(SERVER)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    ready = srv.stdout.readline().strip()
    if ready != "SERVER_READY":
        print("SERVER_START_FAILED", ready)
        srv.kill()
        return 2
    result = subprocess.run(
        [client, "127.0.0.1", port],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=20,
    )
    server_out = srv.stdout.read()
    srv.wait(timeout=5)
    created = os.path.isfile(path)
    if created:
        os.unlink(path)
    evidence = ROOT / "evidence"
    evidence.mkdir(exist_ok=True)
    (evidence / (name + ".client.out")).write_text(result.stdout)
    (evidence / (name + ".server.out")).write_text(server_out)
    (evidence / (name + ".cmd.out")).write_text(
        "CMD_FILE_CREATED %s\nCMD_RC %d\n" % (created, result.returncode)
    )
    print("CLIENT_RC", result.returncode)
    print("CMD_FILE_CREATED", created)
    print("SERVER_ATTACK_SENT", "SERVER_ATTACK_SENT" in server_out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
