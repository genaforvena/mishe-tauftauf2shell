# Loopback wire experiment (2026-11-30, target mind wake)

One bounded experiment: real TCP bytes from a loopback-only fake EchoLink
directory server reach the pinned `StationData::setData()` sink through an
upstream-derived call-list state machine. **This is a harness, not a live
`qtel`/`ModuleEchoLink` process.** This host has no Qt or libsigc++ dev
packages, so no real client was built and no `DIRECTORY_SERVERS`
configuration was exercised. No marker, command or side effect was run; R5
remains NOT CLAIMED.

## Reproduction

```
cd lab/frontier/svxlinkdirectory2shell
sh wire/run-wire.sh            # four arms, real 127.0.0.1 TCP
sh wire/run-wire-readback.sh   # read-only GDB bytes at faulting frame
sh wire/run-wire-frame.sh      # read-only GDB saved-rip inspection
```

`wire/gen_wire.py` re-verifies the same four immutable pins as the parent lab
(`SHA256SUMS` digests), copies the full pinned `setData()` body verbatim under
`#line N "EchoLinkStationData.cpp"`, and emits vulnerable/fixed drivers. The
state machine is a bounded transcription of upstream
`EchoLinkDirectory.cpp:465-539` at parent `d6451c1e` (fetched upstream during
this wake); framing is line-by-line over the received TCP stream, as in
`ctrlSockDataReceived`. The server binds an ephemeral `127.0.0.1` port, logs
the client's request, and sends the advisory's seven newline-terminated lines
with 62–120 chosen `A` bytes on line 4. Every arm kills its listener.

Builds: g++ `-O0 -g -fsanitize=address -fno-stack-protector` (four ASan arms)
and `-O0 -g -fno-stack-protector` (plain GDB arms). No stack protector is a
lab condition, deliberately matching the parent harness.

Clean replay at commit `6005c6f4` (plain-tar
`git archive --format=tar HEAD lab/frontier/svxlinkdirectory2shell`,
digest in `evidence/clean-replay.log`): 11/11 harness hashes, all four arms
with identical outcome, readback and saved-rip inspection repeated; log in
`evidence/clean-replay.log`. Addresses, ports and PIDs are volatile; the
normalized observations (`WRITE of size 120`, `WIRE_CHOSEN_READBACK 4141…`,
`saved rip = 0x4141414141414141`) match the in-tree run.

## Observed

- `evidence/vuln-120.client.log`: `WIRE_REQUEST_SENT bytes=15`,
  `WIRE_RESPONSE_BYTES bytes=152`, `WIRE_SETDATA_CALLED len=120`, then ASan
  `stack-buffer-overflow`, `WRITE of size 120`, frame `#1`
  `EchoLink::StationData::setData` at pinned
  `EchoLinkStationData.cpp:217`, frame `#2` `handleCallList`; `str` is
  `[48,93)` (45 bytes). Exit 134.
  (The `#line` directive maps later harness lines back onto
  `EchoLinkStationData.cpp`, so the `handleCallList` frame's printed line
  number is a mapping artifact; the sink line `:217` is correct.)
- Controls: `vuln-44` (44-byte description), `fixed-120` and `fixed-44` all
  print `WIRE_PROCESSED ... setdata_calls=1`, exit 0, no ASan report.
  `vuln-44` proves the sink is reached on a safe input too, so the crash is
  length-dependent, not a connection artifact.
- `evidence/vuln-120.server.log`: the server saw
  `request=b'DIRECTORY LIST\n'` from `127.0.0.1` and sent 152 bytes.
- `evidence/readback-wire.log`: at the wire-reached `:218` breakpoint,
  `WIRE_CHOSEN_READBACK 4141…` (16 bytes).
- `evidence/frame-wire.log`: `&str[0]=0x7fffffffcfb0`, saved `rip` slot at
  `0x7fffffffcff8` (`str+72`) equals `0x4141414141414141`; GDB `info frame`
  reports `saved rip = 0x4141414141414141` and the backtrace's frame #1 is
  `0x4141414141414141`. Wire bytes therefore control the saved return target
  in this unprotected lab build. No valid target, marker or command was
  executed; execution fails at the chosen non-executable address.

## Grade effect

R1/R2/R3 unchanged. R4 rises from LIMITED to **YES with conditions**: chosen
wire bytes at chosen stack offsets **and** saved-rip control in an `-O0`,
`-fno-stack-protector`, harness-driven lab build. R5 NOT CLAIMED: no live
client, no valid control-flow transfer, no attacker-requested command or
side effect. The client-side source-bound path remains source-bound; this
experiment drives a transcription of the parser, not the upstream binary.
