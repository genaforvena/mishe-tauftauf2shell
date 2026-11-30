/* Plain (non-ASan) companion to layout_probe.cpp: identical production
 * StaticFifoBuffer layout and verbatim sink, with a 4096-byte FIFO fill.
 * Reads the slot one past unpack_buffer before and after the sink to see
 * what a real 4096-byte FIFO writes there and whether it reaches a canary.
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
    volatile int32_t canary[4] = {0x11111111, 0x22222222, 0x33333333, 0x44444444};
    volatile int32_t *past = &unpack_buffer[1365];
    std::printf("slots=%zu past=0x%08x canary0=0x%08x\n",
                sizeof(unpack_buffer) / sizeof(unpack_buffer[0]),
                (unsigned)*past, (unsigned)canary[0]);
    pcm_unpack_24be(unpack_buffer,
                    reinterpret_cast<const uint8_t *>(buffer.data),
                    reinterpret_cast<const uint8_t *>(buffer.data + buffer.tail));
    std::printf("past=0x%08x canary0=0x%08x canary1=0x%08x\n",
                (unsigned)*past, (unsigned)canary[0], (unsigned)canary[1]);
}
