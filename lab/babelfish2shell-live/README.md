# Real PostgreSQL 16 palloc consumer for CVE-2026-119923

This is the consumer-reality experiment owed by the babelfish2shell charter:
does the *real* PostgreSQL 16 allocator give `initStringInfo` a 1024-byte
buffer, and do sender-chosen bytes from the TDS prelogin `memcpy` reach real
adjacent palloc chunks in a live backend process?

## Provisioning (read-only fetch, no external probes)

- Source: `https://ftp.postgresql.org/pub/source/v16.15/postgresql-16.15.tar.bz2`
  (PostgreSQL 16.15, Ubuntu's `pg_config` version 16.15-0ubuntu0.24.04.1).
- Extract under this directory, then:

```sh
cd postgresql-16.15
./configure --prefix="$PWD/../install" --enable-debug \
  --without-readline --without-zlib --without-icu
make -j2
make install
```

`--enable-debug` sets `MEMORY_CONTEXT_CHECKING`, so each palloc chunk stores
its requested size in a 16-byte header; the probe reads that header directly.

## Running

```sh
bash lab/babelfish2shell-live/harness/run.sh
```

The harness builds a PGXS extension, starts a fresh cluster on
`127.0.0.1:15433` with trust auth, runs `harness/probe.sql`, stops the server
and checks the evidence in `harness/evidence/real-palloc-probe.txt`.
No off-loopback traffic and no public infrastructure is contacted.

## Observed 2026-11-28 (PostgreSQL 16.15, 2-core Linux build)

`harness/run.sh` printed `ALL CHECKS PASS`, rc 0. Evidence:
`harness/evidence/real-palloc-probe.txt` (sha256
`66888b92c535f35e189e3006344dc4183afc3a5155627c009329afa2d473ee0e`).
Harness pins: `tds_probe.c`
`8dea4c631e679b882e9ddafe378f3def864f4f5ab17535a78af8a67a0eec10d2`,
`run.sh` `ecf147c926c12c70e195f83da7c64965d0d85cb3316fdf637af0cc5ef921d7c0`,
`probe.sql` `05817af427080da4ae26ba0cf1429e45ede184ebd7dc95376d90945a5e5f26e4`.

- `initStringInfo` really gives `maxlen=1024`; the live backend's
  `GetMemoryChunkSpace` for that chunk is 1032 bytes (PG 16's 8-byte
  `MemoryChunk` header plus MAXALIGN). The next palloc chunk's data starts
  at `val.data+1032`.
- A 4096-byte sender-chosen copy with marker `de ad be ef ca fe ba be`
  changed 3040 bytes of six following real palloc chunks
  (offsets 1032, 2064, 3096 changed 1024/1024/992 bytes),
  `chosen_byte_mismatch=0`; a second marker starting `01 23 45 ...` put
  `01` at the first OOB byte. Length 1050 changed only 18 bytes.
- With the parser's real allocation order (`palloc0(PreLoginOption)` then
  `initStringInfo` per option), the next option struct is the neighbour at
  `+1032`. Its `val.data` field at `+1040` and `next` field at `+1064`
  were each overwritten with all 8 wire bytes, becoming
  `0xbebafecaefbeadde`; three consecutive option structs were clobbered.
  This is pointer control in a live PG allocator, not execution.
- Fixed control: `enlargeStringInfo` before the copy gives
  `final_maxlen=8192` and `changed_opts=0`; safe 512-byte input changes
  nothing.

This does not identify the neighbour in a running Babelfish TDS process or
demonstrate a live endpoint, grooming path or command execution.

## What the probe does

`initStringInfo(&val)` calls `palloc(1024)` exactly as in pinned PostgreSQL
`stringinfo.c.REL_16_STABLE:56-62`. Six following 1024-byte palloc chunks are
filled with known canaries. The consumer then executes
`memcpy(val.data, wire, length)` for a sender-chosen length and sender-chosen
bytes, mirroring `TdsGetbytes` at `tdscomm.c.BABEL_4_8_0:634-659`.
Modes: vulnerable (no resize), fixed (`enlargeStringInfo` before the copy,
from `ab820bdd`), and safe (512-byte length).

## Evidence boundary

This measures the **real PostgreSQL backend allocator and StringInfo** in a
live process. It is *not* a Babelfish TDS endpoint and does not identify the
neighbour object that the real `ParsePreLoginRequest` call site would clobber.
No rung-5 claim follows from it. Author evidence is not independent witness
acceptance.

## W2 — real BABEL_4_8_0 TDS parser on loopback (2026-11-28)

Provider refs (fetched, not probed): Babelfish extensions tag
`BABEL_4_8_0` (`78d5c5dd…`) and the PostgreSQL fork branch
`BABEL_4_8_STABLE__PG_16_11` (`95c4ff07…`). The fork was configured
`--enable-debug --enable-cassert --with-libxml` with ASan; the real
`babelfishpg_tds` extension from the vulnerable tag was built against it.
`harness/tds_stub.c` only publishes the `PLtsql_protocol_plugin` rendezvous
so the wire extension can start without the ANTLR/TSQL build; the vulnerable
parser itself is the real tag source, unmodified.

Wire path: `TdsGetbytes` (`tdscomm.c:635-658`) loops across packet boundaries,
`TdsConsumedBytes` (`:621-625`) sets `TdsDoProcessHeader` at exact packet
drain, and `TdsRecvbuf` (`:285-317`) processes the next header. With
`TDS_DEFAULT_INIT_PACKET_SIZE 4096` the parser needs two PRELOGIN packets to
carry a 4096-byte option. `harness/send_prelogin.py` builds exactly that
(4096-byte packet with status 0, 22-byte packet with status 1, both type
0x12) and targets 127.0.0.1 only.

Observed at 16:55Z (evidence pins below): the marked two-packet request made
the real backend abort with
`AddressSanitizer: heap-buffer-overflow ... WRITE of size 4082 ... #2
TdsGetbytes tdscomm.c:652 #3 ParsePreLoginRequest tdslogin.c:380 #4
TdsProcessLogin tdslogin.c:2011 #5 pe_start tds_srv.c:252`, zero bytes after
an 8192-byte AllocSet region. The 512-byte safe input on the same build
replied with a clean 20-byte prelogin response. The `ab820bdd` fixed control
built from `ext-4.8-fixed/` gave the same clean 20-byte response for both
4096 and 512, with no ASan report. A 2100-byte overflow was also caught by
ASan at the same arena boundary; with `halt_on_error=0` parsing continued,
so the OOB bytes land at the end of the AllocSet block, **not** on the next
`PreLoginOption` struct in this build. No real-parser pointer control or
execution was observed; W1's pointer control remains a parser-faithful
allocator probe, not this endpoint.

Reproduce: `bash harness/build-tds.sh`, `bash harness/build-fixed.sh`, then
`bash harness/run-live.sh` (vulnerable) and
`TDS_LIB=babelfishpg_tds_fixed bash harness/run-live.sh`. Logs land in
`harness/evidence/`; `postgres-asan.log` is overwritten on each run.

Pins: `send_prelogin.py` `d143b704…`, `tds_stub.c` `be00c4e8…`,
`build-tds.sh` `bcd012bc…`, `build-fixed.sh` `01aea74b…`, `run-live.sh`
`7768129c…`. Evidence: `vulnerable-asan.log` `a11cc4a1…`,
`vulnerable-attack.txt` `33fe92ed…`, `vulnerable-safe.txt` `00fc2250…`,
`fixed-asan.log` `3b5888a8…`, `fixed-attack.txt` `04bb4d29…`,
`fixed-safe.txt` `00fc2250…`, `vulnerable-2100-asan.log` `8606a4b6…`,
`vulnerable-2100-recover-asan.log` `87e7ca9d…` (full hashes in git).

Grade: rung 3 (confirmed memory corruption) in a real Babelfish/PostgreSQL
process on loopback, pre-auth, with the fixed and benign controls. Rung 4
chosen-byte/pointer control in this real parser remains UNKNOWN; no rung 5.
Author evidence is not independent witness acceptance.
