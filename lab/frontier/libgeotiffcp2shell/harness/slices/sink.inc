#line 937 "geotifcp-1.7.4.c"
static void
cpStripToTile(unsigned char* out, unsigned char* in,
	uint32_t rows, uint32_t cols, int outskew, int inskew)
{
	while (rows-- > 0) {
		uint32_t j = cols;
		while (j-- > 0)
			*out++ = *in++;
		out += outskew;
		in += inskew;
	}
}
