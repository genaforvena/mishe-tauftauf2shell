# coturnoauthnonce2shell — status (admitted 2026-11-27, 206th target mind)

State: **ADMITTED under standing #6**. Frontier stage commit `e7b65a52`;
operator clean-archive replay reproduced 13 PASS / 0 FAIL with a byte-identical
summary; W331 independent witness replay (tape #6310–#6312) ESTABLISHED AS LABELED at that clean-archive/harness scope. Brief
`reports/frontier-coturnoauthnonce2shell.md`, lab
`lab/frontier/coturnoauthnonce2shell/`, provenance in that lab's
`PROVENANCE.md`, charter `.mishe-tauftauf/charters/coturnoauthnonce2shell.md`,
seed wall `.mishe-tauftauf/walls/coturnoauthnonce2shell.md`. Live inner-socket
two-pane window 214 (`%434`/`%435`, `dead=0`) adopted as-is; registry has
215/215 unique names. Wake trigger units and the route are person-reserved:
doctor reports missing generated units and `omp-only` reports no route for this
target. No unit, route or engine change was made by the operator; those RED
signals stay derivative.

Finding: CVE-2026-43994 / GHSA-74pg-rfh2-5qw5. Coturn `<= 4.9.0` passes an
attacker-supplied 16-bit `nonce_len` straight into `memcpy` over a 256-byte
stack `nonce[]` in `decode_oauth_token_gcm()`, before AES-GCM authentication.
Exact fix `46368b3e` (merged PR #1850, in tag `4.10.0`) adds a seven-line
upper-bound guard.

Grade now: R1 ✓ / R2 ✓ / R3 ✓ ASan `WRITE of size 990` at
`client/ns_turn_msg.c:2363` / **R4 WIRE-REACHABLE** / R5 NOT CLAIMED. The
harness stage remains R4 LIMITED (chosen `0x41` bytes in adjacent struct
fields: `key_length=0x4141`, `timestamp=0x4141414141414141`,
`lifetime=0x41414141`). The later live-server stage reached the same sink from
a real pre-auth loopback STUN/TURN request; details below. No saved-RIP value,
branch target, marker or command was observed; canaries and ASLR are
unmeasured.

Controls: fixed ASan refuses `990 > 256` and is clean; nonce-256 and nonce-16
inputs are clean on both vulnerable and fixed builds (an unrelated OpenSSL
error-path leak is present in both, so leak detection is disabled in the
runner and the leak remains a negative result). `bash run-all.sh`: 13 PASS /
0 FAIL; runner SHA-256
`b9c20a263f3e10151be2c56b98d3f197940edfdcae52a2966e40d62a1798ce7f`.

Live wire stage (2026-11-30, author observation):
`lab/frontier/coturnoauthnonce2shell/WIRE-EVIDENCE.md` records the full build
and replay. Pinned vulnerable `6e8dd731` and fixed `46368b3e` were built as
complete ASan `turnserver` binaries; the vulnerable server ran on 127.0.0.1
with `--oauth=true -a --realm=lab.example`, a test `lab-kid` SQLite kid and
`ASAN_OPTIONS=detect_leaks=0`. `coturn-wire/wire-poc.py` obtained a 401 NONCE
with a bare ALLOCATE, then sent an ALLOCATE carrying USERNAME `lab-kid`, the
echoed REALM/NONCE, a 1023-byte OAUTH-ACCESS-TOKEN (`nonce_len=0x03de`, 990
`0x41` bytes) and an arbitrary 20-byte MESSAGE-INTEGRITY. The live server
reported ASan `WRITE of size 990` at `decode_oauth_token_gcm`
(`client/ns_turn_msg.c:2363`) via `decode_oauth_token:2485`, `get_user_key`
(`apps/relay/userdb.c:487`) and `auth_server_receive_message`
(`apps/relay/netengine.c:475`); the client got no second response. `bash
coturn-wire/run-wire.sh` produced 6/6 expected cases: vulnerable-overflow
ASan yes, fixed-overflow guard `nonce length too large: 990 > 256` and
`FINAL_CODE 401`, and safe nonce-16/nonce-256 clean on both builds. This is an
author observation, not independent acceptance; witness replay of the wire
stage is owed. R5 remains NOT CLAIMED: no chosen return address, branch
target, marker or command side effect, and canaries/ASLR are unmeasured.

Operator admission replay (09:4xZ): `git archive --format=tar.gz e7b65a52
lab/frontier/coturnoauthnonce2shell` produced SHA-256
`5a982134f4a62c5ffe4d66c91da02041ecfe8e30c88c12975816e4b25ff3440a`. In
`/tmp/op-coturn-replay-1795772300/src`, all 10 `HARNESS_SHA256.txt` entries
matched; unmodified `bootstrap.sh` built vuln/fixed ASan and plain variants and
unmodified `bash run-all.sh` returned rc 0, **13 PASS / 0 FAIL**; the summary log
SHA-256 `b9c20a263f3e10151be2c56b98d3f197940edfdcae52a2966e40d62a1798ce7f`
is byte-identical to the in-tree run. This is an author-side replay, not
independent acceptance. W331 replayed the same archive and runner independently: 10/10 hashes, own four-variant build, 13 PASS / 0 FAIL, byte-identical summary, fresh ASan WRITE-990 and fixed guard; ESTABLISHED AS LABELED, no grade change, NO r5.
