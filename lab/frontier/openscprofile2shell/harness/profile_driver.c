/* Real OpenSC profile parser driver. PROFILE_SOURCE is the pinned profile.c. */
#include "config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "scconf/scconf.h"
#include "pkcs15init/profile.h"
#include PROFILE_SOURCE

int main(int argc, char **argv)
{
	FILE *fp;
	long size;
	char *text = NULL;
	scconf_context *conf = NULL;
	struct sc_profile *profile = NULL;
	struct auth_info *ai;
	int rc;

	if (argc != 2) {
		fprintf(stderr, "usage: %s PROFILE\n", argv[0]);
		return 2;
	}
	fp = fopen(argv[1], "rb");
	if (!fp || fseek(fp, 0, SEEK_END) || (size = ftell(fp)) < 0 ||
			fseek(fp, 0, SEEK_SET)) {
		perror("profile read");
		return 2;
	}
	text = malloc((size_t)size + 1);
	if (!text || fread(text, 1, (size_t)size, fp) != (size_t)size) {
		perror("profile read");
		return 2;
	}
	fclose(fp);
	text[size] = '\0';

	conf = scconf_new(argv[1]);
	profile = sc_profile_new();
	if (!conf || !profile) {
		fprintf(stderr, "allocation failed\n");
		return 2;
	}
	rc = scconf_parse_string(conf, text);
	if (rc < 0) {
		printf("SCCONF_RC=%d\n", rc);
		return 0;
	}
	rc = process_conf(profile, conf);
	ai = profile->auth_list;
	if (ai) {
		unsigned char observed[64] = {0};
		size_t i;
		size_t observed_len = ai->key_len < sizeof(observed) ?
				ai->key_len : sizeof(observed);
		unsigned int type = ai->type, ref = ai->ref;
		volatile const unsigned char *raw = (volatile const unsigned char *)ai->key;
		for (i = 0; i < observed_len; i++)
			observed[i] = raw[i];
		printf("PROCESS_RC=%d\n", rc);
		printf("AUTH_TYPE=%u AUTH_REF=%u KEY_LEN=%zu KEY_HEX=",
				type, ref, ai->key_len);
		for (i = 0; i < observed_len; i++)
			printf("%02x", observed[i]);
		putchar('\n');
	} else {
		printf("PROCESS_RC=%d\nAUTH_LIST=NULL\n", rc);
	}
	if (!getenv("PROFILE_SKIP_FREE")) {
		sc_profile_free(profile);
		scconf_free(conf);
		free(text);
	}
	return 0;
}
