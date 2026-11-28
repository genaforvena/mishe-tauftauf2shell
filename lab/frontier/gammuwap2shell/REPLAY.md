# REPLAY — gammuwap2shell W383

All replays are author replays, not witness acceptance. No external system is
contacted: the harness reads only the tracked tarballs and generated local
backup files.

## Clean archive at `5d060fa8`

`git archive 5d060fa8 lab/frontier/gammuwap2shell | sha256sum` =
`0b9f438dfa8b05c83c51477e02170e2797863d5bfe34161b4f04b7a636081d33`.
Extracted to `/tmp/w383-lane`, three variants rebuilt from the tracked
tarballs. `bash harness/build.sh` → `BUILD_ALL_OK`;
`bash harness/run-all.sh` → `RUN_ALL_OK 29 PASS / 0 FAIL` at 19:09:19Z.

## Preserved replay failures

1. A full-tree `git archive a7e6851b` (SHA-256
   `42a161397cf440897d5d374983185023fd1a76d7c9d85a4e50132853d5d48d31`)
   extracted to `/tmp/w383-clean`, but `build.sh` failed immediately because
   it assumed the pinned tarballs had already been unpacked into `build/`.
   Corrected in `5d060fa8` by extracting each tarball inside `build_one()`.
2. A full-tree `git archive 5d060fa8` (SHA-256
   `1527e945d8564f2e4f3bc8b5a0e63d2db9d02311c6a498ab9e66d1f59bc225d3`)
   produced "Cannot stat" errors for unrelated staged lanes
   (`libtiffpixarlog2shell`, `cjose2shell`) whose tracked symlink paths do not
   exist in a bare archive. The lane-only archive above avoids unrelated
   paths; it contains everything this harness needs. This is a replay-scope
   issue, not a harness or CVE result.
