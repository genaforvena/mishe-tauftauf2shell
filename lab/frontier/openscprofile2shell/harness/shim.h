#ifndef OPENSC_SLICE_SHIM_H
#define OPENSC_SLICE_SHIM_H
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

typedef uint8_t u8;
#define SC_SUCCESS 0
#define SC_ERROR_INVALID_ARGUMENTS -1300
#define SC_ERROR_BUFFER_TOO_SMALL -1303

/* Same field order and offsets as OpenSC profile.c's parser state. */
struct state {
	struct state *frame;
	const char *filename;
	void *profile;
	void *file;
	void *pin;
	struct auth_info *key;
};

static void parse_error(struct state *cur, const char *fmt, ...)
{
	va_list ap;
	(void)cur;
	va_start(ap, fmt);
	vfprintf(stdout, fmt, ap);
	va_end(ap);
}
#endif
