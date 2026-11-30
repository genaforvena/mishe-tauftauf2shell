// Lab-only: live RTSP listener from the real UxPlay 1.73.6 libairplay.a.
// No renderer, no mDNS; binds loopback only (patched netutils.c).
#include "raop.h"
#include <cstdio>
#include <cstring>
#include <unistd.h>

static void log_cb(void *, int level, const char *msg) {
    fprintf(stderr, "[raop %d] %s", level, msg);
}
static void audio_stub(void *, raop_ntp_t *, audio_decode_struct *) {}
static void video_stub(void *, raop_ntp_t *, video_decode_struct *) {}

int main() {
    raop_callbacks_t cb;
    memset(&cb, 0, sizeof(cb));
    cb.audio_process = audio_stub;
    cb.video_process = video_stub;
    raop_t *raop = raop_init(&cb);
    if (!raop) { fprintf(stderr, "raop_init failed\n"); return 1; }
    if (raop_init2(raop, 0, "00:11:22:33:44:55", "lab-pairing.key") != 0) {
        fprintf(stderr, "raop_init2 failed\n"); return 3;
    }
    raop_set_log_callback(raop, log_cb, nullptr);
    raop_set_log_level(raop, 4);
    raop_set_plist(raop, "pin", 1234);
    unsigned short tcp[2] = {55444, 0};
    unsigned short udp[3] = {0, 0, 0};
    raop_set_tcp_ports(raop, tcp);
    raop_set_udp_ports(raop, udp);
    unsigned short port = 0;
    if (raop_start_httpd(raop, &port) != 0) {
        fprintf(stderr, "raop_start_httpd failed\n"); return 2;
    }
    fprintf(stderr, "LISTENER_READY port=%u\n", port);
    fflush(stderr);
    for (;;) sleep(1);
}
