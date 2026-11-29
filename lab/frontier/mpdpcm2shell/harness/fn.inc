/* Verbatim bytes from MPD v0.24.10 (and v0.24.11, byte-identical) src/pcm/Pack.cxx:
 * lines 32-41 (ConstructS24), 55-59 (ReadS24BE), 81-89 (pcm_unpack_24be).
 * Pinned source: src/pinned/v0.24.10/Pack.cxx.src_pcm_Pack.cxx
 * sha256 of release tarball: e1a82ed2a7308928360fed633424c8c8fe1ef40eb9051721491cb81725934abc
 * Do not reformat: line numbers are cited in the brief and evidence. */
/**
 * Construct a signed 24 bit integer from three bytes into a int32_t.
 */
static constexpr int32_t
ConstructS24(uint8_t low, uint8_t mid, uint8_t high) noexcept
{
	return int32_t(low) | (int32_t(mid) << 8) | (int32_t(high) << 16) |
		/* extend the sign bit */
		(high & 0x80 ? ~int32_t(0xffffff) : 0);
}

/**
 * Read a packed signed big-endian 24 bit integer.
 */
static constexpr int32_t
ReadS24BE(const uint8_t *src) noexcept
{
	return ConstructS24(src[2], src[1], src[0]);
}

void
pcm_unpack_24be(int32_t *dest,
		const uint8_t *src, const uint8_t *src_end) noexcept
{
	while (src < src_end) {
		*dest++ = ReadS24BE(src);
		src += 3;
	}
}
