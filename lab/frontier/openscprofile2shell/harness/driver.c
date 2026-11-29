/* Local driver for verbatim OpenSC do_key_value() slices. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "shim.h"
#include "struct.inc"
#include "hex.inc"
#ifdef USE_FIXED
#include "slice_fixed.inc"
#else
#include "slice_vuln.inc"
#endif

int main(int argc, char **argv)
{
	static char stdout_buffer[4096];
	struct auth_info *ai;
	struct state state;
	unsigned char observed[64] = {0};
	size_t observed_len, i;
	char *key;
	FILE *fp;
	long size;
	int rc;

	setvbuf(stdout, stdout_buffer, _IOFBF, sizeof(stdout_buffer));

	if (argc != 2 || !(fp = fopen(argv[1], "rb")))
		return 2;
	if (fseek(fp, 0, SEEK_END) || (size = ftell(fp)) < 0 || fseek(fp, 0, SEEK_SET))
		return 2;
	key = malloc((size_t)size + 1);
	if (!key || fread(key, 1, (size_t)size, fp) != (size_t)size)
		return 2;
	fclose(fp);
	key[size] = '\0';
	if (size && key[size - 1] == '\n')
		key[size - 1] = '\0';

	ai = calloc(1, sizeof(*ai));
	memset(&state, 0, sizeof(state));
	state.key = ai;
	if (!ai)
		return 2;
	{
		char *args[] = { key };
		rc = do_key_value(&state, 1, args);
	}
	observed_len = ai->key_len < sizeof(observed) ? ai->key_len : sizeof(observed);
#ifndef NO_OVERFLOW_READBACK
	memcpy(observed, ai->key, observed_len);
#endif
	printf("RC=%d KEY_LEN=%zu KEY_HEX=", rc, ai->key_len);
	for (i = 0; i < observed_len; i++)
		printf("%02x", observed[i]);
	putchar('\n');
#ifndef SKIP_FREE
	free(ai);
	free(key);
#endif
	return 0;
}
