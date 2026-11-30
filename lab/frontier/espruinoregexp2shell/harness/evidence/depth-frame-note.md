# W415 depth pick — plain full-runtime frame layout (negative result)

Binary: `src/vuln/bin/espruino`, ELF x86-64 PIE, debug_info, BuildID
`870128eed93a5817dee04aa2b608397053838ee9`. Plain build (no ASan), same
pinned 2v29 source tree as the real-runtime lane in `PROVENANCE.md`.
No listener, socket or off-loopback probe: GDB runs the local JS files from
`harness/` and `/tmp` only.

## Probe

```
cd lab/frontier/espruinoregexp2shell/src/vuln
gdb -q -batch -ex 'set $wantidx=65' -ex 'set args ../../harness/chosen.js' \
    -x /tmp/espruino-gdb-sweep.cmd
```

`/tmp/espruino-gdb-sweep.cmd` sets a breakpoint at `src/jswrap_regexp.c:216`
(pre-write) and `:218` (post-write) with
`info.groups==9 && jsvStringIteratorGetIndex(txtIt)==$wantidx`, prints the
OOB word and the saved-rip slot, then kills the inferior. Same probe run
for four contexts (index 0 with `harness/poc.js`; 5 with a 5-`A` prefix;
65 with `harness/chosen.js`; 81 with an 81-`A` prefix), all with the
ten-group regex.

## Measured values

`matchInfo` is 168 bytes in this build: `groups` at `info+20`,
`groupStart[9]` at `info+96` (aliases `groupEnd[0]`), `groupEnd[9]` at
`info+168` — exactly one word past the struct. `info` sits at `rbp+16`;
the saved return address sits at `rbp+8`.

| idx | regex context | OOB addr | pre-write word | post-write word | live RIP slot | `ge9 - rip` |
| --- | --- | --- | --- | --- | --- | --- |
| 0 | `poc.js` | `0x7fffffffcaa8` | `0x5555555ec883` | `0x0` | `0x5555555ec987` | 176 |
| 5 | 5-`A` prefix | `0x7fffffffcaa8` | `0x5555555ec883` | `0x5` | `0x5555555ec987` | 176 |
| 65 | `chosen.js` | `0x7fffffffca98` | `0x5555555ec883` | `0x41` | `0x5555555ec987` | 176 |
| 81 | 81-`A` prefix | `0x7fffffffcaa8` | `0x5555555ec883` | `0x51` | `0x5555555ec987` | 176 |

The absolute OOB address shifts with stack depth but the distance to the
live saved RIP is always 176 bytes. The live saved RIP is unchanged after
the write in every case; the backtrace before and after is identical.
Plain run of `chosen.js` exits rc 0 with no crash.

## What the overwritten word is

`0x5555555ec883` maps to file offset `0x98883` (PIE base
`0x555555554000`), which disassembles as:

```
9887e: call 25b7c <jspCheckStackPosition>
98883: xor  $0x1,%eax
```

It is the **spent return address of the caller's own
`jspCheckStackPosition()` call** at pinned line 219, left on the stack
after that call returned and then covered by the by-value `info` argument
block of the recursive call. It is not any active frame's return address:
the ten active `matchhere` frames all save `0x5555555ec987` (line 220),
as do `match`, `jswrap_regexp_exec` and `jswrap_string_match` higher up.
A later `jspCheckStackPosition()` call would push a fresh return address
at the current lower `rsp`, not reuse the spent slot. Clobbering it with
a chosen match index therefore has no control-flow effect.

The adjacent words at `ge9+8` and `ge9+16` hold `txtIt` and `regexp`
pointers (`0x7fffffffd6e0`, `0x7fffffffd7f8`), but the store is only 8
bytes at `ge9` and leaves both untouched.

## Disposition

Structural negative, of the nginx2root "consumer shape" kind: the post-write
increment pins `info.groups` at 9, so every later `(` rewrites the same two
slots; the overflow can never advance beyond one word past `info`. That
word is dead call residue 176 bytes above the live saved RIP, not a live
pointer or control-flow value. R4 stays LIMITED, R5 NO,
`established=false`. The first-index hit with only `info.groups==9` and the
fully-ASan stack-guard failure remain preserved negatives.
