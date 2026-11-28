#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>

/* Lab-only instrumentation: log the real TDS prelogin copy and the bytes it
 * writes past the 1024-byte StringInfo. No debugger/ptrace dependency. */
static void *(*real_memcpy)(void *, const void *, size_t);
static __thread int in_hook;
static int logfd = -1;
static int big_seen;

static void raw(const char *buf, int n)
{
    if (logfd < 0)
        logfd = open("/home/mesh-home/mishe-tauftauf2shell/lab/babelfish2shell-live/harness/evidence/mdbg-hook.log",
                     O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (logfd >= 0)
        (void) write(logfd, buf, (size_t) n);
}

static void say(const char *fmt, ...)
{
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0)
        raw(buf, n > (int) sizeof(buf) ? (int) sizeof(buf) : n);
}

/* Called with in_hook already set so snprintf's own memcpy is not re-hooked. */
static void hexdump(const char *label, const unsigned char *p, size_t len)
{
    char line[160];
    say("%s base=%p len=%zu\n", label, (void *) p, len);
    for (size_t off = 0; off < len; off += 16)
    {
        size_t n = len - off < 16 ? len - off : 16;
        int pos = snprintf(line, sizeof(line), "  +%04zu ", off);
        for (size_t i = 0; i < n; i++)
            pos += snprintf(line + pos, sizeof(line) - pos, "%02x", p[off + i]);
        for (size_t i = n; i < 16; i++)
            pos += snprintf(line + pos, sizeof(line) - pos, "  ");
        pos += snprintf(line + pos, sizeof(line) - pos, " |");
        for (size_t i = 0; i < n; i++)
            pos += snprintf(line + pos, sizeof(line) - pos, "%c",
                            (p[off + i] >= 32 && p[off + i] < 127) ? (char) p[off + i] : '.');
        pos += snprintf(line + pos, sizeof(line) - pos, "|\n");
        raw(line, pos);
    }
}

void *memcpy(void *dst, const void *src, size_t n)
{
    if (!real_memcpy)
        real_memcpy = (void *(*)(void *, const void *, size_t)) dlsym(RTLD_NEXT, "memcpy");
    if (in_hook)
        return real_memcpy(dst, src, n);

    in_hook = 1;
    if (!big_seen && n > 1024)
    {
        void **headp = (void **) dlsym(RTLD_DEFAULT, "TdsPreLoginRequest");
        void *head = headp ? *headp : NULL;
        void *data0 = head ? *(void **) ((char *) head + 8) : NULL;
        if (data0 && dst == data0)
        {
            big_seen = 1;
            say("=== FIRST BIG COPY dst=%p n=%zu ===\n", dst, n);
            say("option0_struct=%p option1_struct=%p option1_data=%p option1_len=%u\n",
                head, *(void **) ((char *) head + 32),
                *(void **) ((char *) head + 32) ? *(void **) ((char *) *(void **) ((char *) head + 32) + 8) : NULL,
                (unsigned) *(uint16_t *) ((char *) head + 4));
            say("delta option1_struct - data0 = %ld\n",
                (long) ((char *) *(void **) ((char *) head + 32) - (char *) data0));
            hexdump("OOB_FIRST_160", (const unsigned char *) data0 + 1024, 160);
            hexdump("OOB_AROUND_1064", (const unsigned char *) data0 + 1040, 64);
        }
    }
    if (dst == (void *) 0xbebafecaefbeaddeUL || dst == (void *) 0xdeadbeefcafebabeUL)
        say("=== CHOSEN_DEST_WRITE dst=%p n=%zu (before real memcpy) ===\n", dst, n);
    in_hook = 0;
    return real_memcpy(dst, src, n);
}
