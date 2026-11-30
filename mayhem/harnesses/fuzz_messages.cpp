// Fuzz the message inbox fed by received M17 packets: the M17 SMS source is
// registered and messages_task(OPMODE_M17) submits its receive slot to the rtx
// stage; this harness plays the rtx stage (rtx_addPacketRx), filling the slot
// the way OpMode_M17 does on a completed packet (src/dst callsigns, deframed
// payload, res = payload length, status DONE). After each packet the inbox is
// browsed and edited (get / markRead / delete) at input-chosen indices.
#include <cstdint>
#include <cstddef>
#include <cstring>
#include "core/messages.h"
#include "protocols/M17/m17.h"
#include "protocols/M17/MessageSource.h"
#include "rtx/rtx.h"

static struct pktDesc *rxSlot;

// rtx stage stand-in: remember the receive descriptor messages.c submits.
int rtx_addPacketRx(struct pktDesc *packet)
{
    packet->status = PKT_STATUS_SUBMITTED;
    rxSlot = packet;
    return 0;
}

int rtx_addPacketTx(struct pktDesc *packet)
{
    packet->status = PKT_STATUS_ERROR;
    packet->res = -1;
    return 0;
}

static volatile size_t sink;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    rxSlot = nullptr;
    messages_init();
    messages_registerSource(&m17_sms_src);
    messages_task(OPMODE_M17);

    // Packet record: [lenLo][lenHi][src 10][dst 10][op][idx] then len payload bytes
    while (size >= 24 && rxSlot != nullptr) {
        size_t len = (size_t)(data[0] | (data[1] << 8)) % (M17_MAX_PACKET_DATA + 1);
        uint8_t op = data[22], idx = data[23];
        const uint8_t *calls = data + 2;
        data += 24; size -= 24;
        if (len > size)
            len = size;
        if (rxSlot->size < M17_PKT_HEADER + len)
            break;

        // As OpMode_M17: strncpy of the decoded callsign strings, which are
        // NUL-terminated (at most 9 characters).
        struct m17Packet *pkt = static_cast<struct m17Packet *>(rxSlot->buffer);
        char call[10];
        memcpy(call, calls, 10); call[9] = '\0';
        strncpy(pkt->src, call, 10);
        memcpy(call, calls + 10, 10); call[9] = '\0';
        strncpy(pkt->dst, call, 10);
        memcpy(pkt->payload, data, len);
        data += len; size -= len;
        rxSlot->res = (ssize_t) len;
        rxSlot->status = PKT_STATUS_DONE;
        struct pktDesc *done = rxSlot;
        rxSlot = nullptr;
        sink += messages_task(OPMODE_M17);
        if (rxSlot == nullptr && done->status == PKT_STATUS_SUBMITTED)
            rxSlot = done;

        size_t n = messages_count();
        sink += messages_countUnread();
        if (n == 0)
            continue;
        size_t i = idx % n;
        const struct message *m = messages_get(i);
        if (m != nullptr && m->body != nullptr)
            sink += strlen(m->body) + strlen(m->sender) + strlen(m->recipient);
        switch (op % 4) {
            case 1: messages_markRead(i, true); break;
            case 2: messages_delete(i); break;
            case 3: if (m != nullptr) sink += messages_findBySequence(m->sequence); break;
            default: break;
        }
    }

    // Leave OPMODE_M17 so the inbox storage is released.
    if (rxSlot != nullptr)
        rxSlot->status = PKT_STATUS_IDLE;
    messages_task(OPMODE_NONE);
    messages_terminate();
    return 0;
}
