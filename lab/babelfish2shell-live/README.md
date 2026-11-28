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
