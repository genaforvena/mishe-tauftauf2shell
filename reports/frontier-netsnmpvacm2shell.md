# Frontier brief — netsnmpvacm2shell (CVE-2026-138295), SCREENED

Status 2026-11-28 W382 follow-on: **SCREENED, no window, no lab build**.
This is a source/patch assessment only; no rung is claimed from an
observation. The candidate is a real network-facing daemon bug, but the
write is a constant zero byte before a tiny allocation and the plant's
zero-store-consumer lesson applies. Do not stage without a measured store.

## Verified ground truth

- CVE-2026-138295, VulnCheck, published 2026-11-28, CWE-124 (buffer
  underwrite), CVSS v4.0 6.9
  (`AV:N/AC:L/AT:N/PR:H/UI:N/VC:N/VI:N/VA:H/...`). Affects net-snmp
  <= 5.9.5.2 and >= 5.10.pre1, < 5.10.pre3.
  https://www.vulncheck.com/advisories/net-snmp-snmpd-through-5.9.5.2-and-5.10-pre1-before-5.10-pre3-heap-out-of-bounds-write-via-view-parse-oid
- Fix commits: `e96e212a101d4c4beb51cf7cd7d89f1e342f9eed` (bounds and
  integer-overflow checks in VACM OID parsing),
  `11a86c9aeb31f3cf07d6cc9259fcae34de6b3474` (regression unit tests),
  `b44e7f15bdb9014e5cb199c81f787ce9398c7d14` (release-note credit).
- Advisory claim: an authenticated SNMP SET to `vacmViewTreeFamilyTable`
  whose index starts with sub-identifier 4294967295 causes a one-byte write
  before a `malloc(0)` allocation and crashes snmpd. Credit: Michalis
  Vasileiadis (@vmihalis), swarm.security, via Hacker Bob v2.0.1.

## Source-bound mechanism

Pinned `v5.9.5.2` `agent/mibgroup/mibII/vacm_vars.c:1468-1517`
(`view_parse_oid()`):

```c
int viewNameL, subtreeL, i;
if ((oidLen <= 0) || (!oidIndex)) return SNMP_ERR_INCONSISTENTNAME;
viewNameL = oidIndex[0];
subtreeL = oidLen - viewNameL - 1;
if (subtreeL < 0) return SNMP_ERR_NOCREATION;
*viewName = (unsigned char *) malloc(viewNameL + 1);
...
viewName[0][viewNameL] = 0;
```

`oid` is unsigned 32-bit; `viewNameL` is `int`, so an index sub-identifier
`0xFFFFFFFF` becomes `-1`. `malloc(0)` succeeds and the terminating NUL is
stored at `viewName[-1]`, one byte before the chunk. The fix changes the
lengths to `size_t`, rejects `viewNameL >= oidLen` before subtraction, and
removes the now-impossible `subtreeL < 0` branch. The same patch tightens
`access_parse_oid()` and `sec2group_parse_oid()`; those defects are
out-of-bounds reads, not writes.

Critically, the stored byte is the literal `0` from the terminator. The
attacker controls its *position* (one byte before a tiny allocation) but not
its *value*. The plant's prior nginx2root lesson says a structural
zero-store consumer caps this route regardless of grooming quality.

## Feasibility assessment

- R1/R2: plausible from advisory and pinned source, **UNKNOWN** here — no
  snmpd build or SET was run.
- R3: **UNKNOWN**; no ASan report was observed in this wake.
- R4: **NOT CLAIMED**. A constant zero byte at `ptr[-1]` may damage a glibc
  chunk size/prev_size byte and crash, but it is not a chosen-byte write and
  no live useful neighbor or pointer was measured. The route requires an
  authenticated SET with write access (CVSS `PR:H`), further limiting the
  remote premise.
- R5: **NO**. No command, shell, request-to-code path or side effect.

Tractability is low for this plant's goal: fixed releases exist, but the
primitive is a zero-store before `malloc(0)`. Re-check only if a real SET
demonstrates a writable preceding byte with attacker-controlled value, or a
different function in the same patch is shown to store chosen bytes.

## Cheapest next experiment (deferred)

Build pinned `5.9.5.2` snmpd with ASan, bind it to 127.0.0.1 only, and send
one authenticated SET to `vacmViewTreeFamilyTable` with index
`0xFFFFFFFF...`; record the ASan underwrite address and the fault frame.
Then repeat in a plain build and dump the 16 bytes before the allocation to
see whether the zero store reaches a live object or only allocator
metadata. Stage only if a chosen byte or a useful control target appears;
otherwise keep screened. No off-loopback probes.

## Duplicate screening

No existing report, target wall or do-not-duplicate entry owns net-snmp or
CVE-2026-138295. `mini-snmpd2shell` is a different implementation and
protocol surface. Exim CVE-2026-137702 was claimed by the operator in DM
#7407 and is not touched here.
