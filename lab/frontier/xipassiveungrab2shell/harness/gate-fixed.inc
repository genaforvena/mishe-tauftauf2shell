/* Verbatim constants and predicate from pinned xorg-server 21.1.25
 * Xi/xipassivegrab.c lines 49-51 and 356-362 (fix 37a1847a60c6). The
 * request/window/dispatch scaffolding is replaced by a scalar gate so the
 * pinned predicate can be exercised without a full X server. */
#define AllModifiersMask ( \
	ShiftMask | LockMask | ControlMask | Mod1Mask | Mod2Mask | \
	Mod3Mask | Mod4Mask | Mod5Mask )

static int
fixed_gate(uint32_t modifier)
{
    if (modifier != XIAnyModifier && (modifier & ~AllModifiersMask))
        return 1;                 /* BadValue, before the sink */
    return 0;                     /* continue to DeletePassiveGrabFromList */
}
