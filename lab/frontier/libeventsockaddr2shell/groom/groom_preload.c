#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

/* Lab-only constructor: map a real, unlocked recursive pthread_mutex_t at a
 * known low address so the AF_UNIX peer can supply that address in the six
 * bytes at sun_path[102..107].  No libevent code is modified. */
static void __attribute__((constructor)) groom_init(void)
{
	const char *hex = getenv("GROOM_ADDR");
	const char *out = getenv("GROOM_ADDR_FILE");
	if (!hex || !out)
		return;

	unsigned long long addr = strtoull(hex, NULL, 0);
	void *want = (void *)(uintptr_t)addr;
	void *p = mmap(want, 4096, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
	if (p != want) {
		dprintf(2, "[groom] mmap failed for 0x%llx: %s\n", addr, strerror(errno));
		_exit(97);
	}

	pthread_mutexattr_t attr;
	if (pthread_mutexattr_init(&attr) != 0 ||
	    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE) != 0 ||
	    pthread_mutex_init((pthread_mutex_t *)p, &attr) != 0) {
		dprintf(2, "[groom] mutex init failed\n");
		_exit(98);
	}

	int fd = open(out, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd >= 0) {
		dprintf(fd, "0x%llx\n", addr);
		close(fd);
	}
	dprintf(2, "[groom] recursive pthread_mutex_t at 0x%llx\n", addr);
}
