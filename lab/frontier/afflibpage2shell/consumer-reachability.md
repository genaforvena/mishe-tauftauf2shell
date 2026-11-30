# Consumer reachability for `af_get_page()` badblock fill (2026-11-30)

## Question

The pinned vulnerable sink only performs the underflowing fill when a caller
opens the image with `AF_BADBLOCK_FILL` in `af_open`'s mode argument:

```
lib/afflib_pages.cpp:183   if(data && (af->openmode & AF_BADBLOCK_FILL) && errno == ENOENT)
lib/afflib_pages.cpp:185   for(size_t i = 0;i <= af->image_pagesize - af->image_sectorsize; i+= af->image_sectorsize)
lib/afflib_pages.cpp:187   memcpy(data+i,af->badflag,af->image_sectorsize);
```

`af->openmode` is assigned verbatim from `af_open`/`af_open_with`'s third
argument (`lib/afflib.cpp:237-238`). Does any real consumer set that bit?

## In-tree AFFLIB tools: no

`grep AF_BADBLOCK_FILL src-vuln` finds only the definition
(`include/afflib/afflib.h:221`) and the check above. Every `af_open` call in
`src-vuln/tools/` passes `0`, `O_*` flags with a Unix file mode, or a fixed
numeric mode; none passes bit 30. Examples:

- `tools/affcat.cpp:352` — `af_open(*argv,O_RDONLY,0)`
- `tools/affuse.c:213` — `af_open(argv[argc-2], O_RDONLY|O_EXCL, 0)`
- `tools/affinfo.cpp:136,513` — `af_open(infile,O_RDONLY,0)`
- `tools/affverify.cpp:509` — `af_open(fn,O_RDONLY,0666)`
- `tools/affsegment.cpp:178,183` — `openmode = 0666`, no option changes it
- `pyaff/pyaff.pyx:12` — `af_open(..., afflib.O_RDONLY, 0)`

The second fill loop (`afflib_pages.cpp:309-321`) does not need the flag, but
for a caller buffer of at least `image_pagesize` its final `memcpy` ends at
`image_pagesize - (image_pagesize % sectorsize)`, i.e. inside the buffer. All
in-tree direct callers allocate at least `af_page_size(af)`: `affcompare.cpp:281-299`,
`affconvert.cpp:419-420`, `affcopy.cpp:244-251`, `affinfo.cpp:285-288`,
`affrecover.cpp:89-90`, `affsign.cpp:158-159`, `affxml.cpp:176-193`,
`lib/crypto.cpp:600-604`, `lib/afflib_stream.cpp:70-71`.

## External reverse dependencies checked: no

Debian `apt-cache rdepends libafflib0t64` lists `libtsk19t64`, `xmount`,
`sleuthkit`, `python3-tsk`, `afflib-tools`, `libafflib-dev`. Source fetched
read-only as provisioning; no target contact:

- `https://raw.githubusercontent.com/mika/xmount/master/xmount.c`, SHA-256
  `e8bfa3906cd1b5631296ab59e8d839a13db843a630721ff7e3538eafa16f3c92`:
  `:2869` `af_open(ppInputFilenames[0],O_RDONLY,0)`.
- `https://raw.githubusercontent.com/sleuthkit/sleuthkit/develop/tsk/img/aff.c`,
  SHA-256 `1db4fa7aab65296b95687fa66424b358b89042f71d0324f02b5c6f347add180c`:
  `:343` `af_open(image, O_RDONLY | O_BINARY, 0)`, reads via `af_read` (`:55`).

A Sourcegraph global code search for `AF_BADBLOCK_FILL` including archived and
forked repositories returned 0 matches, but reported 8 unavailable backends;
this is an inconclusive search, not proof of absence.

## Stock-consumer control on the crafted image

Compiled two unmodified tools from the vulnerable pin against the same ASan
static library used by the harness:

```
cd lab/frontier/afflibpage2shell
python3 gen_aff.py runs/stock-consumer.aff 4096 100    # SHA-256 f6fa12bd...
S=src-vuln
g++ -fsanitize=address -g -O1 -fno-omit-frame-pointer \
  -I$S -I$S/include/afflib -I$S/lzma443/C -I$S/lzma443/C/7zip/Compress/LZMA_Alone \
  $S/tools/affcat.cpp $S/lib/.libs/libafflib.a \
  -lmd -lcrypto -lcurl -lexpat -lrt -lz -lreadline -llzma -pthread -o runs/affcat-vuln-asan
# affinfo needs -I$S/lib for s3_glue.h
ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 ./runs/affcat-vuln-asan -p 78 -b runs/stock-consumer.aff
ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 ./runs/affinfo-vuln-asan runs/stock-consumer.aff
```

Observed: `affcat` rc 0 with empty stdout; `affinfo` rc 0 printing
`sectorsize 4096`, `pagesize 100`, `Page segments: 0`; no `AddressSanitizer`
output in either. The crafted image has no page segments, so these tools never
take the missing-page fill branch even before the mode check.

## Disposition

No real consumer calling `af_get_page()` with `AF_BADBLOCK_FILL` was found in
AFFLIB's own tools, its Python binding, xmount, or The Sleuth Kit. The
demonstrated overflow remains rung 3: verbatim pinned sink with a harness-owned
caller buffer and an explicit flag that stock consumers do not pass. Rung 4 and
rung 5 remain NOT CLAIMED. Preserved negatives: no public PoC page was
reachable (404/403, no Wayback capture), the plain underflow loop faults before
readback, and stock consumers are clean on the crafted image.
