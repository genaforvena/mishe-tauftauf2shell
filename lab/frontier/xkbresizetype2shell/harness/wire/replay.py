"""Standalone two-phase XkbSetMap replay of upstream 89101a6c6618 test."""
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from xclient import RawX11Connection, X11Error, X11Reply
from proto import xkb

display = int(sys.argv[1]) if len(sys.argv) > 1 else 99
with RawX11Connection(display) as client:
    opcode = client.xkb_use_extension(1, 0)
    print(f"XKB_OPCODE={opcode}", flush=True)

    client.send_request(xkb.GetMapRequest(
        opcode=opcode, full=xkb.XkbKeyTypesMask | xkb.XkbKeySymsMask))
    resp = client.recv_response(timeout=10.0)
    if not isinstance(resp, X11Reply):
        print(f"GETMAP_FAIL {resp!r}", flush=True)
        sys.exit(2)
    reply = xkb.GetMapReply.from_bytes(resp.data[:32], resp.data[32:])
    min_key, max_key = reply.min_key_code, reply.max_key_code
    n_keys = max_key - min_key + 1
    n_types = reply.n_types + reply.first_type
    type_idx = n_types
    print(f"MIN_KEY={min_key} MAX_KEY={max_key} N_KEYS={n_keys} "
          f"N_TYPES={n_types} NEW_TYPE={type_idx}", flush=True)

    levels1, groups = 2, 4
    syms_per_key = groups * levels1
    type_wire = struct.pack("<BBHBBBB", 0, 0, 0, levels1, 0, 0, 0)
    sym_data = b"".join(
        struct.pack("<BBBBBBH", *([type_idx] * 4 + [groups, levels1, syms_per_key]))
        + b"".join(struct.pack("<I", 0x41414141 if s % 2 else 0x51515151)
                   for s in range(syms_per_key))
        for _ in range(n_keys)
    )
    total_syms = n_keys * syms_per_key
    print(f"PHASE1_BYTES={len(type_wire) + len(sym_data)} "
          f"TOTAL_SYMS={total_syms} CHOSEN=0x41414141/0x51515151", flush=True)
    client.send_request(xkb.SetMapRequest(
        opcode=opcode,
        present=xkb.XkbKeyTypesMask | xkb.XkbKeySymsMask,
        flags=xkb.XkbSetMapResizeTypes,
        min_key_code=min_key, max_key_code=max_key,
        first_type=type_idx, n_types=1,
        first_key_sym=min_key, n_key_syms=n_keys,
        total_syms=total_syms & 0xFFFF,
        payload=type_wire + sym_data))
    resp = client.recv_response(timeout=10.0)
    print(f"PHASE1_RESP={type(resp).__name__} "
          + (f"error={resp.error_code}" if isinstance(resp, X11Error) else ""),
          flush=True)
    if isinstance(resp, X11Error):
        sys.exit(3)

    levels2 = int(sys.argv[2]) if len(sys.argv) > 2 else 63
    type_wire2 = struct.pack("<BBHBBBB", 0, 0, 0, levels2, 0, 0, 0)
    client.send_request(xkb.SetMapRequest(
        opcode=opcode, present=xkb.XkbKeyTypesMask, flags=0,
        min_key_code=min_key, max_key_code=max_key,
        first_type=type_idx, n_types=1, payload=type_wire2))
    time.sleep(1.0)
    resp = client.recv_response(timeout=2.0)
    print(f"PHASE2_RESP={type(resp).__name__} "
          + (f"error={resp.error_code}" if isinstance(resp, X11Error) else ""),
          flush=True)
    client.send_request(xkb.GetMapRequest(
        opcode=opcode, full=xkb.XkbKeyTypesMask | xkb.XkbKeySymsMask))
    back = client.recv_response(timeout=10.0)
    if isinstance(back, X11Reply):
        back_reply = xkb.GetMapReply.from_bytes(back.data[:32], back.data[32:])
        types = back_reply.types or []
        target = types[type_idx] if type_idx < len(types) else None
        print(f"READBACK_TYPES={len(types)} TOTAL_TYPES={back_reply.total_types} "
              f"TARGET_LEVELS={target.num_levels if target else 'UNKNOWN'}", flush=True)
        syms = back_reply.sym_maps or []
        if syms:
            first = syms[0]
            print(f"READBACK_FIRST_SYMMAP={first!r}"[:400], flush=True)
    else:
        print(f"READBACK_FAIL={type(back).__name__}", flush=True)
    print("REPLAY_DONE", flush=True)
