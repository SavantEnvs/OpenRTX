// Fuzz the M17 receive chain above the demodulator: soft-bit frames go through
// FrameDecoder::decodeFrame (sync detection, Viterbi, Golay, deinterleave);
// packet frames are reassembled by PacketDeframer and parsed as SMS; LSFs are
// decoded to callsigns and meta text, as OpMode_M17 does on air reception.
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <string>
#include "protocols/M17/FrameDecoder.hpp"
#include "protocols/M17/PacketDeframer.hpp"
#include "protocols/M17/SmsPacket.hpp"
#include "protocols/M17/MetaText.hpp"
#include "protocols/M17/Callsign.hpp"
#include "protocols/M17/LinkSetupFrame.hpp"

using namespace M17;

static volatile size_t sink;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FrameDecoder decoder;
    PacketDeframer deframer;
    MetaText meta;
    static uint8_t pktBuf[1024];
    deframer.init(pktBuf, sizeof(pktBuf));
    decoder.reset();

    softFrame_t soft;
    const size_t n = soft.size();
    while (size >= n) {
        // One input byte per soft bit, scaled to the full 0..0xFFFF range.
        for (size_t i = 0; i < n; i++)
            soft[i] = (uint16_t)(data[i] * 257u);
        data += n;
        size -= n;

        FrameType type = decoder.decodeFrame(soft);
        switch (type) {
        case FrameType::LINK_SETUP:
        case FrameType::STREAM: {
            LinkSetupFrame lsf = decoder.getLsf();
            if (lsf.valid()) {
                std::string src = lsf.getSource();
                std::string dst = lsf.getDestination();
                sink += src.size() + dst.size();
                meta.addBlock(lsf.metadata());
                const char *t = meta.getText();
                if (t != nullptr)  // NULL until all blocks arrived
                    sink += strlen(t);
            }
            if (type == FrameType::STREAM)
                {
                StreamFrame sf = decoder.getStreamFrame();
                sink += sf.getFrameNumber();
            }
            break;
        }
        case FrameType::PACKET: {
            DeframerResult r = deframer.pushFrame(decoder.getPacketFrame());
            if (r == DeframerResult::COMPLETE) {
                size_t textLen = 0;
                const char *txt = smsPacket_getText(deframer.data(),
                                                    deframer.length(),
                                                    &textLen);
                if (txt != nullptr) {
                    for (size_t i = 0; i < textLen; i++)
                        sink += (uint8_t)txt[i];
                }
                deframer.reset();
            } else if (r != DeframerResult::IN_PROGRESS) {
                deframer.reset();
            }
            break;
        }
        default:
            break;
        }
    }
    return 0;
}
