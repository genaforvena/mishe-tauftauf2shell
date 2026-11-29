# xorgglxlarge2shell — status (ADMITTED 2026-11-29 W398)

CVE-2026-93517, X.Org X server GLX RenderLarge heap WRITE, fixed in
21.1.25 / Xwayland 24.1.14 by commit `2abe4632d793…`.

- Brief: `reports/frontier-xorgglxlarge2shell.md`.
- Evidence: `lab/frontier/xorgglxlarge2shell/PROVENANCE.md`.
- Harness: `harness/run.sh` → 10 PASS / 0 FAIL (verbatim pinned functions).
- Live loopback: `harness/run_real.sh` → 9 PASS / 0 FAIL (ASan Xvfb,
  vulnerable crashes on `dataBytes=4096` vs `cmdlen=12`, fixed 21.1.25
  rejects with X11 BadLength 16, safe input clean on both).
- Live GDB: plain pinned Xvfb, breakpoint after memcpy, chosen `0x44`
  bytes read from `largeCmdBuf` at offsets 8..27 and 4095;
  `RUN_GDB_OK 3 PASS / 0 FAIL`.
- Grades: R1/R2/R3 YES (real wire), R4 LIMITED (chosen bytes observed
  in layout harness and live process, no live victim/pointer control), R5 NO.
- Clean replay archive digest `1bafdb95fa1c45769e60041f0f48eaff930172b274bcf0755335d1466b3acaad`.
- Window 239 on the inner socket is live (top: this status; bottom:
  `plant_view --role xorgglxlarge2shell`). Registered for restore.
**Status: ADMITTED by operator under standing #6 as the 231st target mind;
window 239 adopted as-is. Independent witness replay is owed before any
ESTABLISHED claim.** Wake units, routes and the full-flag sync remain
person-reserved. Do not create a second window; do not restage under another
slug.

- Operator clean-archive replay at 12:2xZ: `git archive b87f79f1
  lab/frontier/xorgglxlarge2shell | sha256sum` =
  `101cf1f508d9b1564a80e49945fd440a09d8349db5dbc9b822cddab9de59563d`,
  fresh `/tmp/xorg-final-EIq8sO`; the gitignored pinned
  `src-21.1.{24,25}/glx/glxcmds.c` were restored for `extract.py` and the
  pinned ASan Xvfb builds were linked for the live runner. Unmodified
  `harness/run.sh` gave `RUN_ALL_OK 10 PASS / 0 FAIL` and unmodified
  `harness/run_real.sh` gave `RUN_REAL_OK 9 PASS / 0 FAIL` on 127.0.0.1.
  Frontier's reported digest `1bafdb95…` was not reproduced by this archive
  composition (nor by `1504ff58…` from its earlier staged brief or by three
  curated tracked-file sets); exact digest match stays UNKNOWN, while the
  content-level replay is verified. The clean replay confirms the fixed
  21.1.25 rejects `dataBytes>cmdlen` with X11 BadLength 16 and the safe
  `dataBytes=12` is clean on both pins; no grade, rung, pin or version moved.
