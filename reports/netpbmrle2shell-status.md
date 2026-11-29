# netpbmrle2shell — status (ADMITTED 2026-11-29 W397)

**Status: ADMITTED by operator under standing #6 as the 230th target mind;
window 238 adopted as-is. Independent witness replay is owed before any
ESTABLISHED claim.** Two-pane window 238 on the inner tmux socket was adopted
as-is; wake units, routes and the full-flag sync remain person-reserved.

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
- Operator clean-archive replay at 11:42Z: `git archive e1a71ad4
  lab/frontier/netpbmrle2shell | sha256sum` =
  `56c484a2a90263f0b56280f105021882c1d8d049672101af75a79e2e07b0ec7a`,
  fresh `/tmp/operator-netpbm-kqx1Cn`, unmodified `harness/run.sh` (SHA-256
  `a45013e11fda6835ae85d480c1719f7df3e2a3c4447b36b7227be4fbd47a0d56`):
  four pins OK, ASan `WRITE of size 2` at `fn-vuln.inc:122 in readChannels`
  0 bytes after a 20-byte region, padded layout
  `CHOSEN_BYTES_AT_PLANTED_OFFSET=YES COUNT=1014 FIRST_OFFSET=0`, fixed
  r5317 and safe length 10 clean, `RUN_ALL_OK 6 PASS / 0 FAIL`, rc 0.
