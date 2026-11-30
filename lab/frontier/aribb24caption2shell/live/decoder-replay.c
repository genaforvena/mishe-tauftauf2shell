/* File-fed replay through FFmpeg's REAL libaribb24 subtitle decoder.
 * No network, no player: reads one crafted PES from argv[1] into an AVPacket
 * and hands it to avcodec_decode_subtitle2(), which invokes the pinned
 * libaribb24 v1.0.3 arib_parse_pes() inside libavcodec/libaribb24.c:308.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <libavcodec/avcodec.h>

static unsigned char *read_file(const char *path, size_t *out)
{
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(2); }
    if (fseek(f, 0, SEEK_END)) exit(2);
    long n = ftell(f);
    if (n <= 0 || fseek(f, 0, SEEK_SET)) exit(2);
    unsigned char *b = malloc((size_t)n);
    if (!b || fread(b, 1, (size_t)n, f) != (size_t)n) exit(2);
    fclose(f);
    *out = (size_t)n;
    return b;
}

int main(int argc, char **argv)
{
    if (argc != 2) { fprintf(stderr, "usage: %s FILE\n", argv[0]); return 2; }
    size_t len;
    unsigned char *data = read_file(argv[1], &len);
    const AVCodec *codec = avcodec_find_decoder(AV_CODEC_ID_ARIB_CAPTION);
    if (!codec) { fprintf(stderr, "no ARIB_CAPTION decoder\n"); return 2; }
    AVCodecContext *ctx = avcodec_alloc_context3(codec);
    if (!ctx) return 2;
    ctx->profile = AV_PROFILE_ARIB_PROFILE_C; /* default UNKNOWN fails init */
    if (avcodec_open2(ctx, codec, NULL) < 0) {
        fprintf(stderr, "decoder open failed\n");
        return 2;
    }
    AVPacket *pkt = av_packet_alloc();
    if (!pkt || av_new_packet(pkt, (int)len) < 0) return 2;
    memcpy(pkt->data, data, len);
    AVSubtitle sub;
    memset(&sub, 0, sizeof(sub));
    int got = 0;
    int ret = avcodec_decode_subtitle2(ctx, &sub, &got, pkt);
    printf("DECODER_REPLAY ret=%d got=%d packet=%zu codec=%s\n",
           ret, got, len, codec->name);
    avsubtitle_free(&sub);
    av_packet_free(&pkt);
    avcodec_free_context(&ctx);
    free(data);
    return ret < 0 ? 1 : 0;
}
