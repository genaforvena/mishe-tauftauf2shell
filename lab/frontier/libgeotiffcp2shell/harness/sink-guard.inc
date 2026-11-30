#line 937 "geotifcp-local-guard.c"
/* LOCAL GUARD only — not a vendor fix and not an upstream release.
 * Byte-for-byte the pinned sink plus a bounds check using harness globals
 * that stand in for the destination capacity at the caller. */
static void
cpStripToTile(unsigned char* out, unsigned char* in,
	uint32_t rows, uint32_t cols, int outskew, int inskew)
{
	while (rows-- > 0) {
		uint32_t j = cols;
		while (j-- > 0) {
			if ((size_t)(out - g_out) >= g_out_cap) return;
			*out++ = *in++;
		}
		out += outskew;
		in += inskew;
	}
}
