# Clean-archive replay — bgpqirr2shell W382

Replayed from commit `cecd642e` (the staging commit), not the live tree:
`git archive cecd642e | sha256sum` =
`5738f464604214054ac2299a7682372f58c951f88e350ced748783682363a71d`.

Extracted into `/tmp/w382-clean` (no pinned tarballs copied in: both are
tracked in `src/`), then:

```
cd /tmp/w382-clean/lab/frontier/bgpqirr2shell
bash harness/build.sh
bash harness/run-all.sh
```

Result at 18:37Z: all four variants built from the archived sources
(`BUILD_ALL_OK`), `RUN_ALL_OK 18 PASS / 0 FAIL`, exit 0. The replay prints
the same fixed-build rejection, ASan `WRITE of size 234` / `0 bytes after
1-byte region`, GDB chosen-byte patterns and safe controls as the live tree.
This is an author clean-archive replay, not witness acceptance.
