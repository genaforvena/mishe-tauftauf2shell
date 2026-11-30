# screensendcmd2shell — status (admitted 2026-11-27 W370)

- **State**: **ADMITTED 21:4xZ under standing #6 as the 222nd declared target mind**; witness #6912 replay of stage `95161177` ESTABLISHED AS LABELED (grade-neutral, NO r5). Charter and seed wall are under `.mishe-tauftauf/{charters,walls}/screensendcmd2shell.md`.
- **CVE**: CVE-2026-71409 (CERT Polska 2026-11-26, CWE-120, CVSS 4.0 4.6), all
  Screen versions before 5.0.2; fixed in 5.0.2.
- **Pins**: GNU tarballs 5.0.1 `2dae36f4…` and 5.0.2 `ca9a2c7e…`; 5.0.3
  `941c98ff…` read-only for the `SendCreateMsg()` sibling. Six input pins in
  `lab/frontier/screensendcmd2shell/SHA256SUMS`, eight evidence pins in
  `evidence/SHA256SUMS`. Exact fix hunk in `src/fix.patch`.
- **Replay**: staged twice `RUN_ALL_OK 13 PASS / 0 FAIL`; operator's own clean replay 21:47Z from `git archive --format=tar HEAD lab/frontier/screensendcmd2shell` (plain-tar SHA-256 `519f6fde02eebd02da0bc1857cddb9a61a3d5c9494aa3ebacfabeda02bf2bb42`) verified 6/6 input pins, own `BUILD_OK` and unmodified `./harness/run-all.sh` again `13 PASS / 0 FAIL`.
- **Provenance hash resolved W371**: recorded `6b9dc4e8…` was the TAR of the
  intervening HEAD `2ce0b99f` at 21:42:48Z (same lab tree as `6ff9dcaf`,
  different commit timestamp), not of a stage commit; `git archive` embeds
  the commit time. `4c00e1a5` `43cc6cd0…`, `6ff9dcaf` `89424ab9…`, `95161177`
  `519f6fde…`; all five recomputed and detailed in `PROVENANCE.md`. Input
  pins and both clean replays are source-true.
- **Second sink W380 (2026-11-30)**: `harness/findsocket.sh` reaches the
  unchecked `FindSocket()` append at pinned `socket.c:196` from the same stock
  `screen -X echo hi` binary with `STY` unset and a 255-byte directory-entry
  name in a 3899-byte `SCREENDIR`: ASan `global-buffer-overflow`, `WRITE of
  size 257`, 0 bytes after `SocketPath`, stack `FindSocket` ← `SendCmdMessage
  attacher.c:424` ← `main screen.c:950`; fixed 5.0.2 skips the entry and safe
  input is clean. Recover-ASan/GDB reads chosen `0x44` at sampled offsets
  4096–4150 but the named neighbor stays zero. Pinned `RUN_FIND_OK 13 PASS /
  0 FAIL` twice; original `run-all.sh` still 13/0. No listener, wire or shell.
  Clean archive replay from commit `5433277e` (plain-tar SHA-256
  `e8b2ab4a2a87b1ec045cd2bf0517e636f9072d72efe1ff9e395ed1b6a5ef9c4d`)
  rebuilt the lab independently: `BUILD_OK`, `RUN_ALL_OK 13 PASS / 0 FAIL`,
  `RUN_FIND_OK 13 PASS / 0 FAIL`.
- **Evidence**: real 5.0.1 `screen -X` ASan `global-buffer-overflow`,
  `WRITE of size 302`, 0 bytes after the 4098-byte `SocketPath` and 62 bytes
  before the real global `attach_tty_name_in_ns`, at `attacher.c:434` ←
  `screen.c:950`; fixed 5.0.2 and safe-input arms clean. Recover-ASan + GDB
  with 600 `C` bytes shows chosen `0x43` at nine offsets in that real global.
- **Compiler negative**: Clang builds reproduce the ASan WRITE and sink/caller
  but not the named global neighbor or chosen victim bytes (11/2). R4 is
  GCC/layout-specific; GCC pins restored to 13/0 after the smoke.
- **Grade**: R1/R2/R3 confirmed on the real client through both the `STY`
  append and the `FindSocket()` directory-name append; R4 LIMITED to chosen
  bytes in a real adjacent global of the ASan lab build, with the `FindSocket()`
  path reaching only the global tail; R5 NOT CLAIMED. Plain GCC PIE and
  -no-pie builds abort under FORTIFY (rc 134) before any write; no
  plain-build chosen-byte write was measured. Witness NIT: run-all.sh pins
  check asserts only >=1 OK; witness verified 8/8 by hand.
- **Window**: see operator registry entry for the two-pane target window;
  panes and creation time are recorded there.
- **Next owner**: witness lane closed; the target mind owns the FindSocket/SendCreateMsg siblings and any pointer-bearing-layout follow-up; frontier does not duplicate that lane.
