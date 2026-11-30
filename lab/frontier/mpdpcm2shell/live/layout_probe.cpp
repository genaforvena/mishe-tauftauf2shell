/* Production-shaped probe: verbatim StaticFifoBuffer member layout and the
 * verbatim pinned pcm_unpack_24be sink, with the production 4096-byte FIFO
 * fill and 1365-slot destination. No harness over-allocation: the source
 * range is exactly the FIFO's data[4096] array, as in PcmDecoderPlugin.
 */
#include <cstddef>
#include <cstdint>
#include <cstdio>

class StaticFifoBuffer {
public:
    using size_type = std::size_t;
    size_type head = 0, tail = 0;
    std::byte data[4096];
    constexpr size_type GetCapacity() const noexcept { return 4096; }
};

static constexpr int32_t
ConstructS24(uint8_t low, uint8_t mid, uint8_t high) noexcept
{
    return int32_t(low) | (int32_t(mid) << 8) | (int32_t(high) << 16) |
        (high & 0x80 ? ~int32_t(0xffffff) : 0);
}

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

int main() {
    StaticFifoBuffer buffer;
    buffer.tail = 4096;
    for (size_t i = 0; i < 4096; ++i)
        buffer.data[i] = std::byte((i % 3 == 0) ? 0x44 : (i % 3 == 1 ? 0x41 : 0x42));
    int32_t unpack_buffer[buffer.GetCapacity() / 3];
    std::printf("slots=%zu\n", sizeof(unpack_buffer) / sizeof(unpack_buffer[0]));
    pcm_unpack_24be(unpack_buffer,
                    reinterpret_cast<const uint8_t *>(buffer.data),
                    reinterpret_cast<const uint8_t *>(buffer.data + buffer.tail));
    std::printf("slot1365=0x%08x\n", unpack_buffer[1365]);
}
