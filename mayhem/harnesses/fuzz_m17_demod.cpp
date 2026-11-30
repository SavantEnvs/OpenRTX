// Fuzz the M17 demodulator with raw baseband: input bytes are signed 16-bit
// little-endian samples (as the radio's ADC / tests/platform/m17_replay_tool
// deliver them), fed one by one to Demodulator::sample(); each complete frame
// is passed to FrameDecoder::decodeFrame like OpMode_M17 does.
#include <cstdint>
#include <cstddef>
#include "protocols/M17/Demodulator.hpp"
#include "protocols/M17/FrameDecoder.hpp"

using namespace M17;

static volatile unsigned sink;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return -1;
    bool invert = data[0] & 1;
    data++; size--;

    Demodulator demod;
    FrameDecoder decoder;
    demod.init();
    for (size_t i = 0; i + 1 < size; i += 2) {
        int16_t s = (int16_t)(uint16_t)(data[i] | (data[i + 1] << 8));
        if (demod.sample(s, invert)) {
            FrameType t = decoder.decodeFrame(demod.getSoftFrame());
            sink += (unsigned)t;
        }
    }
    demod.terminate();
    return 0;
}
