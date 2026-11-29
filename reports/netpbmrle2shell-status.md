# netpbmrle2shell — staged status (W397, 2026-11-29)

**Status: STAGED by frontier, window 238 live; operator admission and
independent witness replay owed.** This is not an admitted target mind yet.

Claim: Netpbm `sgitopnm` `readChannels()` RLE offset-table heap WRITE,
CVE-2026-120431, fixed in SVN `r5317` (versions 10.86.51 / 11.02.29 /
11.15.07). Brief: `reports/frontier-netpbmrle2shell.md`. Pins, hashes and
negative results: `lab/frontier/netpbmrle2shell/PROVENANCE.md`.

Observed on this host: pinned r5316 functions over a crafted SGI file give
ASan `heap-buffer-overflow`, `WRITE of size 2` at `fn-vuln.inc:122`, 0 bytes
past a 20-byte `temp` allocation; a padded layout build reads 1014 chosen
`0x44` bytes past that region at offsets 0..2026. Pinned r5317 is clean;
safe declared length 10 is clean on both pins. `RUN_ALL_OK 6 PASS / 0 FAIL`.

Grades: R1/R2/R3 observed with file input into pinned functions; R4 LIMITED
(chosen bytes past a heap object, no natural victim, no pointer control or
command side effect); R5 NO. No live `sgitopnm` process was exercised.
