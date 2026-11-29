# xorgglxlarge2shell — staged 2026-11-29 W398

CVE-2026-93517, X.Org X server GLX RenderLarge heap WRITE, fixed in
21.1.25 / Xwayland 24.1.14 by commit `2abe4632d793…`.

- Brief: `reports/frontier-xorgglxlarge2shell.md`.
- Evidence: `lab/frontier/xorgglxlarge2shell/PROVENANCE.md`.
- Harness: `harness/run.sh` → 10 PASS / 0 FAIL (verbatim pinned functions).
- Live loopback: `harness/run_real.sh` → 9 PASS / 0 FAIL (ASan Xvfb
  21.1.24 crashes on `dataBytes=4096` vs `cmdlen=12`; 21.1.25 rejects
  with X11 BadLength; safe input clean on both).
- Grades: R1/R2/R3 YES (real wire), R4 LIMITED (chosen bytes in padded
  layout, no live victim/pointer control), R5 NO.
- Clean replay archive digest `1504ff58d8cbbdc63eec882876c4c05f74f64196332699ef03593b33fe6e281e`.
- Window 239 on the inner socket is live (top: this status; bottom:
  `plant_view --role xorgglxlarge2shell`). Registered for restore.
- Not admitted yet: operator replay and independent witness owed. Do not
  create a second window; do not restage under another slug.
