/* Harness-only driver for the verbatim libgeotiff 1.7.4 cpStripToTile sink.
 * No TIFF parsing here: rows/cols/skew stand in for the values computed by
 * writeBufferToContigTiles() from TIFFTAG_TILELENGTH/TILEWIDTH tags.  All
 * input bytes are local argv data; no network, no external system. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned char *g_out;
static size_t g_out_cap;

#ifdef GUARDED
#include "sink-guard.inc"
#else
#include "slices/sink.inc"
#endif

/* Breakpoint target for the plain-build GDB readback. */
void report_written(unsigned char *base, size_t cap)
{
#ifndef ASAN_BUILD
	size_t i;
#endif
	printf("REPORT cap=%zu", cap);
#ifndef ASAN_BUILD
	for (i = 32; i < 40; i++)
		printf(" off%zu=%02x", i, base[i]);
#else
	(void)base;
#endif
	printf("\n");
}

int main(int argc, char **argv)
{
	const char *mode = argc > 1 ? argv[1] : "attack";
	unsigned char fill = argc > 2 ? (unsigned char)strtol(argv[2], NULL, 0) : 0x51;
	const size_t cap = 32;
	uint32_t rows = 32;
	uint32_t cols = 4;
	unsigned char in[256];
	unsigned char *out;
	size_t i;

	if (!strcmp(mode, "safe"))
		rows = 8;                 /* 8 * 4 == cap: no overflow */
	else if (!strcmp(mode, "skew")) {
		rows = 12;                /* gaps: 4 writes per row, outskew 8 */
		cols = 4;
	} else if (strcmp(mode, "attack")) {
		fprintf(stderr, "modes: attack|safe|skew [fill]\n");
		return 2;
	}

	for (i = 0; i < sizeof(in); i++)
		in[i] = (i < 32) ? 0x41 : fill;
	out = (unsigned char *)malloc(cap);
	if (!out)
		return 3;
	/* Neighbouring allocation: in the plain build the chosen-byte overrun
	 * lands in this object's user data, not the allocator's top chunk. */
	{
		unsigned char *tail = (unsigned char *)malloc(256);
		if (!tail)
			return 3;
		memset(tail, 0, 256);
	}
	memset(out, 0, cap);
	g_out = out;
	g_out_cap = cap;

	if (!strcmp(mode, "skew"))
		cpStripToTile(out, in, rows, cols, 8, 0);
	else
		cpStripToTile(out, in, rows, cols, 0, 0);

#ifndef ASAN_BUILD
	{
		size_t chosen = 0;
		for (i = cap; i < 128; i++)
			if (out[i] == fill)
				chosen++;
		printf("CHOSEN_COUNT chosen=%zu of=%zu\n", chosen, 128 - cap);
	}
#endif
	report_written(out, cap);
	printf("CASE_DONE mode=%s rows=%u cols=%u fill=%02x\n", mode, rows, cols, fill);
	return 0;
}
