# netpbmrle2shell — lab provenance (W397, 2026-11-29)

## Claim and pins (read-only public provisioning; no external probes)

- CVE `CVE-2026-120431`, VulnCheck advisory dated 2026-11-02, HIGH/CVSS 8.5:
  "Netpbm before 10.86.51, 11.02.29 and 11.15.07 contains a heap-based
  buffer overflow in sgitopnm's `readChannels()` when processing RLE-compressed
  SGI images; crafted SGI files with oversized offset table lengths write
  controlled data past the heap buffer."
  <https://www.vulncheck.com/advisories/netpbm-before-10.86.51-11.02.29-and-11.15.07-sgitopnm-heap-buffer-overflow>
- Upstream fix: SourceForge SVN commit `r5317`, "fix buffer overrun when offset
  table specifies invalidly long file data for a line", parent `r5316`.
  <https://sourceforge.net/p/netpbm/code/5317/>
- Vulnerable pin `r5316` and fixed pin `r5317` source files:
  `https://svn.code.sf.net/p/netpbm/code/!svn/bc/5316/trunk/converter/other/sgitopnm.c`
  and `.../bc/5317/...` (the exact URLs referenced by the advisory).

SHA-256, verified by `sha256sum -c PINS.sha256`:

```
9fc9178886ba797b9d9f379350ca2b2fb109f327d11c2f0e5371850c8e4079a0  pins/advisory-vulncheck.html
ba20d8ea4d9f1cec251bee5a231f0b50f4fdf5fd959a088d6fec27fbf0ae958e  pins/fix-r5317.html
a848470a13c729fb08f0244a48bbb2e5ac9de98e8ec791a06f2a193e3f3ee292  pins/sgitopnm-r5316.c
b910db6387e1aa0168f6a1239d919710c2e928e3a5a23eee15d3b0ef234ff74d  pins/sgitopnm-r5317.c
```

## Verbatim function extraction

`harness/extract.py` slices from `static TabEntry * readTable(` up to
`static void imageToPnm(` — no line numbers. This carries `readTable()`,
`rleDecompress()`, `readChannels()` (r5316) and additionally
`readLineViaTableEntry()` (r5317) byte-for-byte. Hashes:

```
1ea99f065da7e486e67e9fea2abbf56d1474ed75f4f937127a4b07e691ce4d7a  harness/fn-vuln.inc   (4291 bytes)
b9731ecb303a441005862fdf0f8b4b6ce64908e3c5a12728cd4a1a98b550f6f9  harness/fn-fixed.inc  (5303 bytes)
```

`harness/harness.c` supplies only the surrounding types (`Header` fields used
by the pinned functions, `TabEntry`, `ScanElem`, `WORSTCOMPR`, `pm_filepos`),
stubs (`pm_error`, `pm_seek2`, `getByte`, `getByteAsShort`, `getBigShort`,
`getBigLong`, `readerr`) and an allocator behind the pinned `MALLOCARRAY`
macros. It does not reimplement the data path. `main()` parses a real crafted
SGI file from disk; every byte read into the pinned `temp[]` comes from that
file.

## Source-bound mechanism

Vulnerable r5316 `readChannels()`:

```c
if (table)
    MALLOCARRAY_NOFAIL(temp, WORSTCOMPR(head->xsize));   /* 2*xsize+2 elements */
...
long const length = head->bpc == 2 ? table[sgiIndex].length / 2
                                   : table[sgiIndex].length;
for (i = 0; i < length; ++i)
    if (head->bpc == 1) temp[i] = getByteAsShort(ifP);   /* fn-vuln.inc:122 */
```

`length` comes from the file's RLE offset table with no bound against
`WORSTCOMPR(xsize)`. Fixed r5317 replaces the shared worst-case array with a
per-line exact-size allocation in `readLineViaTableEntry()`:

```c
MALLOCARRAY(compressedLine, length);       /* fn-fixed.inc:94 */
if (!compressedLine) pm_error(...);
for (i = 0; i < length; ++i)
    compressedLine[i] = getByteAsShort(ifP);  /* fn-fixed.inc:109 */
```

## Crafted files and observations

`harness/make_sgi.py` emits 512-byte SGI header (magic `0x01da`, storage RLE,
bpc 1, dimension 2, xsize 4, ysize 1, zsize 1), one table entry
`start=520`, then 1024 bytes of line data. First line byte is `0` (RLE
terminator, so `rleDecompress()` returns before touching the destination);
remaining bytes are chosen `0x44`. `WORSTCOMPR(4) = 10` shorts = 20 bytes,
so the 1024-byte declared length overruns by 1014 shorts.

- `evidence/vuln-asan-attack.out`: `AddressSanitizer: heap-buffer-overflow`,
  `WRITE of size 2` at `harness/fn-vuln.inc:122` in `readChannels()`,
  "0 bytes after 20-byte region", allocation at `fn-vuln.inc:93`.
- `evidence/vuln-layout-attack.out`: `CHOSEN_BYTES_AT_PLANTED_OFFSET=YES
  COUNT=1014 FIRST_OFFSET=0` — chosen `0x44` bytes at offsets 0..2026 past the
  pinned 20-byte `temp` region. The layout build pads each pinned allocation
  and wraps `free()` so the region can be inspected after return; ASan builds
  use the unpadded allocator.
- `evidence/fixed-asan-attack.out`: clean; the fixed pin allocates the
  declared length exactly.
- `evidence/fixed-layout-attack.out`: `CHOSEN_BYTES_AT_PLANTED_OFFSET=NO
  NO_TEMP_RECORD` (no 10-element worst-case `temp` exists in the fixed pin).
- `evidence/vuln-asan-safe.out`, `evidence/vuln-layout-safe.out`: declared
  length 10 fits the 10-element buffer; clean, no chosen byte past it.

`bash harness/run.sh` → `RUN_ALL_OK 6 PASS / 0 FAIL`, rc 0. Content-based
checks; ASan PIDs make summary line hashes replay-unstable.

## Grades

R1 reproducible trigger (crafted SGI file into pinned functions), R2 observed
accounting failure (1024 vs `WORSTCOMPR(4)=10`), R3 ASan-confirmed WRITE-2
heap corruption, R4 **LIMITED** (chosen `0x44` bytes at measured offsets after
a 20-byte heap object; no natural heap victim, pointer control, dereference
or benign marker execution), R5 **NO**. Real `sgitopnm` binary build not yet
attempted; no live server process exists in this lane.

## Negatives preserved

- A first replay attempt failed with `undefined reference to __real_free`
  because the linker flag `-Wl,--wrap=free` was dropped by the shell loop;
  fixed by passing the fourth pair field. A later attempt lost the loop's
  `done` and the layout probe's `#endif` during edits; both were restored.
- The safe-layout check initially failed because the probe returned rc 1 for
  a "NO" observation; the probe now exits 0 and `run.sh` judges the printed
  `CHOSEN_BYTES` line. All three edits are reflected in the passing replay.
