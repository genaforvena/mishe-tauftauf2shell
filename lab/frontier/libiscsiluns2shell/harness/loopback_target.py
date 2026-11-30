#!/usr/bin/env python3
"""Minimal loopback-only iSCSI target for the REPORT LUNS wire experiment.

Answers login, NOP-Out, text and SCSI commands. REPORT LUNS (0xa0) replies
with a configurable short Data-In payload (default four bytes). Binds
127.0.0.1 only and exits after one client connection.
"""
import argparse
import socket
import struct
import time

LOGIN_KEYS = (
    b"TargetPortalGroupTag=1\0"
    b"AuthMethod=None\0"
    b"HeaderDigest=None\0"
    b"DataDigest=None\0"
    b"MaxRecvDataSegmentLength=8192\0"
    b"MaxBurstLength=262144\0"
    b"ImmediateData=Yes\0"
    b"InitialR2T=No\0"
    b"\0"
)


def be32(value):
    return struct.pack(">I", value & 0xFFFFFFFF)


def send_pdu(sock, hdr, payload=b""):
    """Send BHS plus payload padded to a 4-byte boundary."""
    sock.sendall(hdr + payload + b"\0" * ((-len(payload)) % 4))


def header(opcode, flags, itt, cmdsn=1, statsn=1, data_len=0,
           lun=None, ttt=0xFFFFFFFF, datasn=0, offset=0, status=0,
           expcmdsn=None):
    """Build a 48-byte response PDU.

    Response PDUs carry StatSN at byte 24, ExpCmdSN at 28, MaxCmdSN at 32;
    bytes 36-39 are login/SCSI status, DataSN for Data-In. Login request is
    immediate and does not consume a CmdSN, so its reply echoes ExpCmdSN.
    """
    return b"".join((
        bytes([opcode, flags, 0, 0]),
        bytes([0, (data_len >> 16) & 0xFF, (data_len >> 8) & 0xFF, data_len & 0xFF]),
        lun if lun is not None else b"\0" * 8,
        be32(itt),
        be32(ttt),
        be32(statsn),
        be32(cmdsn + 1 if expcmdsn is None else expcmdsn),  # ExpCmdSN
        be32(cmdsn + 1),      # MaxCmdSN
        be32(status if opcode != 0x25 else datasn),
        be32(offset),
        b"\0\0\0\0",          # reserved / residual
    ))


def recv_exact(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            return data
        data += chunk
    return data


def run(port, reply_hex, max_connections):
    payload = bytes.fromhex(reply_hex)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(1)
    listener.settimeout(30)
    for connection in range(max_connections):
        try:
            conn, addr = listener.accept()
        except socket.timeout:
            print("target: accept timeout", flush=True)
            break
        print(f"target: connection {connection+1} from {addr[0]}:{addr[1]}", flush=True)
        conn.settimeout(10)
        statsn = 1
        try:
            while True:
                hdr = recv_exact(conn, 48)
                if len(hdr) < 48:
                    break
                opcode = hdr[0] & 0x3F
                flags = hdr[1]
                dsl = int.from_bytes(hdr[5:8], "big")
                ahs = hdr[4] * 4
                wire = recv_exact(conn, dsl + ahs + (-dsl) % 4)
                if len(wire) < dsl + ahs + (-dsl) % 4:
                    break
                data = wire[:dsl]
                itt = int.from_bytes(hdr[16:20], "big")
                ttt = int.from_bytes(hdr[20:24], "big")
                cmdsn = int.from_bytes(hdr[24:28], "big")
                print(f"target: opcode=0x{opcode:02x} flags=0x{flags:02x} "
                      f"itt={itt} cmdsn={cmdsn} dsl={dsl}", flush=True)
                if opcode not in (0x03, 0x01):
                    print(f"target: hdr={hdr.hex()}", flush=True)
                if opcode == 0x03:  # login request
                    out = header(0x23, 0x87, itt, cmdsn, statsn,
                                 len(LOGIN_KEYS), expcmdsn=cmdsn)
                    send_pdu(conn, out, LOGIN_KEYS)
                elif opcode == 0x00:  # stray NOP-Out: ignore
                    pass
                elif opcode == 0x04:  # text request
                    body = b"EndOfData=Yes\0\0"
                    out = header(0x24, 0x81, itt, cmdsn, statsn, len(body))
                    send_pdu(conn, out, body)
                elif opcode == 0x01:  # SCSI command
                    cdb = hdr[32:48]
                    print(f"target: cdb={cdb.hex()}", flush=True)
                    if cdb and cdb[0] == 0xA0:  # REPORT LUNS
                        out = header(0x25, 0x81, itt, cmdsn, statsn,
                                     len(payload), lun=hdr[8:16])
                        send_pdu(conn, out, payload)
                    else:  # generic success, no data
                        out = header(0x26, 0x00, itt, cmdsn, statsn,
                                     0, lun=hdr[8:16])
                        send_pdu(conn, out)
                elif opcode == 0x05:  # logout request
                    send_pdu(conn, header(0x26, 0x80, itt, cmdsn, statsn, 0))
                    break
                else:
                    print(f"target: unhandled opcode 0x{opcode:02x}", flush=True)
                statsn += 1
        except (ConnectionResetError, BrokenPipeError, socket.timeout) as exc:
            print(f"target: connection ended: {exc}", flush=True)
        finally:
            conn.close()
    listener.close()
    print("target: exiting", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=3260)
    parser.add_argument("--reply-hex", default="00000000")
    parser.add_argument("--max-connections", type=int, default=1)
    args = parser.parse_args()
    run(args.port, args.reply_hex, args.max_connections)
