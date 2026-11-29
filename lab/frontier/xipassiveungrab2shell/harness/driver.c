/* Driver for CVE-2026-93523 pinned-function harness.
 * The only server-derived values are protocol constants from pinned headers;
 * the overflowing function itself is included verbatim from fn-vuln.inc. */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

typedef unsigned int Mask;          /* CARD32, _XSERVER64 branch of X11/X.h:78-87 */
#define MasksPerDetailMask 8        /* xorg-server-21.1.24 include/inputstr.h:165 */

/* X11/X.h modifier bits and XI2.h XIAnyModifier (1U << 31). */
#define ShiftMask   1
#define LockMask    2
#define ControlMask 4
#define Mod1Mask    8
#define Mod2Mask    16
#define Mod3Mask    32
#define Mod4Mask    64
#define Mod5Mask    128
#define XIAnyModifier (1U << 31)

#include "fn-vuln.inc"
#ifdef FIXED
#include "gate-fixed.inc"
#endif

int
main(int argc, char **argv)
{
    uint32_t modifier;
    Mask *mask;
    unsigned int idx;
    size_t offset;
    uint32_t after, expected;

    if (argc != 2) {
        fprintf(stderr, "usage: %s MODIFIER\n", argv[0]);
        return 2;
    }
    modifier = (uint32_t) strtoul(argv[1], NULL, 0);

#ifdef FIXED
    if (fixed_gate(modifier)) {
        printf("RETURN=1 GATE=BADVALUE MOD=0x%08x SINK=NO\n", modifier);
        return 0;
    }
#endif

    mask = DeleteDetailFromMask(NULL, modifier);
    if (!mask) {
        printf("RETURN=1 ALLOC=FAIL\n");
        return 1;
    }
    idx = MASKIDX(modifier);
    offset = (size_t) idx * sizeof(Mask);
    after = mask[idx];
    expected = ~0U & ~BITMASK(modifier);

    printf("RETURN=0 GATE=PASS MOD=0x%08x MASK=%p IDX=%u OFFSET=%zu "
           "BIT=%u WORD_AFTER=0x%08x EXPECTED=0x%08x SINK=YES MATCH=%s\n",
           modifier, (void *) mask, idx, offset, modifier & 31,
           after, expected, after == expected ? "YES" : "NO");
    free(mask);
    return 0;
}
