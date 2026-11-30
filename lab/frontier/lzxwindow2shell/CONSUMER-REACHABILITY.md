# CAB/WIM consumer reachability of the LZX window-desync (W312, 2026-11-30)

Scope: read-only source analysis of the verbatim pinned 26.05 tree extracted
from `pins/vuln.tar.gz` (SHA-256 per `pins/SHA256SUMS`). No upstream source was
edited for this analysis. Local `7zz` ASan build from that same tree is at
`src-vuln/7zip-26.05/CPP/7zip/Bundles/Alone2/_o/7zz` (built with
`make -f makefile.gcc -j4 FLAGS_FLTO='-fsanitize=address -fno-omit-frame-pointer'`;
rc 0, gcc/g++ 13.3.0). Smoke: prints version, `7zz a -tcab -mLZX=21` returns
`E_NOTIMPL` (7-Zip's own CAB writer cannot emit LZX, so a CAB must be
hand-generated).

## Required transition (from the established harness result)

The stale-`_pos` OOB write needs a caller to invoke, on ONE decoder object:

1. `Set_KeepHistory(true)` and a 21-bit `Set_DictBits_and_Alloc(21)`, decode
   enough uncompressed bytes to advance `_pos` past 32768 (raw
   `CPP/7zip/Compress/LzxDecoder.cpp:1396-1397`);
2. `Set_DictBits_and_Alloc(15)` WITHOUT an intervening `Set_KeepHistory(false)`
   (`:1490-1514` reallocates `_win` to 32800 bytes but does not clear `_pos`);
3. `Code_WithExceedReadWrite(...)` while `_keepHistory` is still true
   (`:1444-1464` skips the `_pos = 0` reset at `:1448` and the guard at `:1463`
   wraps), so `:1396` copies to `_win + stalePos`.

The reset that kills it is at `:1446-1450`:

```
if (!_keepHistory) { _pos = 0; _overDict = false; }
```

`_keepHistory` is written only by the constructor (`:565`) and
`Set_KeepHistory` (`LzxDecoder.h:85`); `_keepHistoryForNext` (`:566`, `:620`)
does not feed back into `_keepHistory`.

## CAB consumer: `CPP/7zip/Archive/Cab/CabHandler.cpp`

- One decoder per `Extract()` call: `CMyUniquePtr<NLzx::CDecoder> lzxDecoder;`
  at `:940`; `Create_if_Empty()` at `:1034`.
- `Set_DictBits_and_Alloc(folder.MethodMinor)` is called ONCE per folder at
  `:1035`, before that folder's block loop at `:1065`.
- `bool keepHistory = false;` is re-declared at `:1059` for EVERY folder, and
  `:1206` calls `lzxDecoder->Set_KeepHistory(keepHistory)` before the first
  block of each folder. So the first block of every folder necessarily takes
  the `_pos = 0` reset at decoder `:1448`.
- `keepHistory = true;` at `:1241` is set only after a block succeeds; it is
  scoped to that folder. No code path calls the window setter while it is true.
- Multi-volume continuation (`:1098-1107`) advances `volIndex`, resets
  `locFolderIndex = 0; bl = 0;` and `continue`s the SAME block loop — it does
  NOT re-call `Set_DictBits_and_Alloc`. The decoder keeps the window chosen
  from the original folder (`:1035`, using `mvItem.VolumeIndex`'s folder).
- Multi-volume header validation rejects a continuation folder whose window
  differs: `CabIn.cpp:442-455` compares `MethodMajor`/`MethodMinor` of the last
  folder of volume v-1 and first folder of volume v when
  `IsTherePrevFolder()` is set, returning false on mismatch.

Conclusion: within the pinned 26.05 CAB reader, no CAB byte sequence —
one-volume, multi-volume, continuation or otherwise — reaches step 2/3 above.
The window shrink always coincides with a fresh folder whose first block has
`keepHistory == false`.

## WIM consumer: `CPP/7zip/Archive/Wim/WimIn.cpp`

`:149-154`: `Set_WimMode(true)`, `Set_ExternalWindow_DictBits(unpackBuf.Data,
chunkSizeBits)`, `Set_KeepHistoryForNext(false)`, `Set_KeepHistory(false)`.
`Set_ExternalWindow_DictBits` (`LzxDecoder.h:88-94`) sets `_needAlloc=false`
and calls `SetParams2` but also does not clear `_pos`; however the immediately
following `Set_KeepHistory(false)` makes the next `Code_WithExceedReadWrite`
take the same `:1448` reset. No stale-pos write here either.

## CHM consumer: `CPP/7zip/Archive/Chm/ChmHandler.cpp`

Full in-tree caller enumeration (grep of the pinned `CPP` tree for
`Set_DictBits_and_Alloc`, `Set_ExternalWindow_DictBits`, `Set_KeepHistory`)
finds only three LZX consumers: CAB, WIM and CHM. CHM:

- One decoder for the whole `Extract()` call: `CMyUniquePtr<NLzx::CDecoder>
  lzxDecoder;` at `:537`.
- `Set_DictBits_and_Alloc(lzxInfo.GetNumDictBits())` at `:630`, once per
  extracted item/section, before that section's block loop at `:690`.
- `Set_KeepHistory(b > 0)` at `:706`: the first block of every folder has
  `b == 0` and therefore applies `Set_KeepHistory(false)` before
  `Code_WithExceedReadWrite` at `:722`.

So CHM has the same ordering as CAB: the window setter may see a stale `_pos`
and `_keepHistory == true` from the previous section, but no decode happens
between it and the `:706` reset. No in-tree consumer reaches the wrap.

## Disposition

The ASan `WRITE of size 4096` at raw `LzxDecoder.cpp:1396` is REAL in the
verbatim pinned decoder but is reachable only through a caller that keeps
history across a window-size change. None of the three in-tree LZX consumers
(CAB, WIM, CHM) does that. The published "continuation folder sets the 15-bit
window" delivery therefore has no demonstrated path to `7zz x` in this build:
R4 and R5 remain NOT CLAIMED. The depth pick #6012 should be revised: either
identify a different real consumer of `NLzx::CDecoder` that changes window
bits with keepHistory true, or record the target as structurally capped at R3.

## Negatives preserved

- `7zz a -tcab -mLZX=21` returned `E_NOTIMPL`; no valid LZX CAB was generated
  in this wake, so no empirical two-volume feed was run. This note is a source
  analysis, not a reproduced extraction.
- The FILE-vtable/FSOP-to-`system()` claim in the public writeup remains
  untested.


## Empirical control (same wake)

`consumer-order.cpp` replays the exact two orderings against the verbatim
pinned decoder; built for both pins with
`-fsanitize=address -fno-omit-frame-pointer -O1 -g`, run with
`ASAN_OPTIONS=detect_leaks=0:abort_on_error=1` and near geometry `0x9000`.
Outputs in the gitignored `runs/order-<pin>-<order>.out`:

| pin | ordering | rc | PHASE3 | ASan |
| --- | --- | --- | --- | --- |
| 26.05 | harness (keepHistory stays true) | 134 | fault at raw `:1396` | heap-buffer-overflow |
| 26.05 | consumer (`:1206` Set_KeepHistory(false)) | 0 | `pos=0 winSize=32768` | none |
| 26.06 | harness | 0 | `pos=4096` (setter reset) | none |
| 26.06 | consumer | 0 | `pos=0` | none |

So the pinned vulnerable decoder itself is unchanged; only the caller ordering
differs. The `_pos = 0` reset at decoder `:1448` executes before `CodeSpec` and
before the `:1396` copy, so the consumer ordering cannot reach the wrap at
`:1463` regardless of what the following block decodes.

Shape negative: PHASE3 returns `S_FALSE` in the consumer-order runs because the
synthetic fresh-stream block omits the 1-bit x86-translation header that
`CodeSpec:1347` reads when `_keepHistory == false` (the harness block was
built for keepHistory=true). This is the same already-preserved PHASE3
`S_FALSE` harness-shape negative; the safety conclusion rests on the reset
at `:1448` occurring before any copy, not on a successful decode.