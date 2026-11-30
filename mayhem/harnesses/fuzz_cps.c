// Fuzz the libc codeplug (CPS) driver with an untrusted codeplug file: the
// input is written to a temporary file and opened with cps_open(), then every
// contact, channel, bank header and bank entry is read back, and a few edits
// (insert/overwrite) are applied to exercise the offset arithmetic.
//
// The edit phase only runs on a codeplug whose header counts fit the file, see
// counts_fit_file(). cps_insert*() renumber references by looping over
// header.ch_count and over every bank's ch_count (up to 65535 x 65535) with
// file I/O per step and no size check, so a mutated header would otherwise turn
// nearly every input into a multi-second one. That unbounded loop is an
// upstream weakness (a crafted codeplug stalls the editor) reported in the PR.
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "interfaces/cps_io.h"

static char path[4096];

// The codeplug layout documented in openrtx/include/core/cps.h: header, the
// contact array, the channel array, b_count uint32_t bank offsets, then a
// *dense* structure of all banks (bankHdr_t + ch_count uint32_t each), with
// offsets relative to the end of the offset table. cps_create()/cps_insert*()
// always produce files that satisfy this; check it on the raw bytes.
static int counts_fit_file(const uint8_t *data, size_t size)
{
    cps_header_t h;
    if (size < sizeof(h))
        return 0;
    memcpy(&h, data, sizeof(h));
    size_t base = sizeof(h) + (size_t) h.ct_count * sizeof(contact_t)
                + (size_t) h.ch_count * sizeof(channel_t)
                + (size_t) h.b_count * sizeof(uint32_t);
    if (base > size)
        return 0;
    size_t banks = 0;
    for (uint16_t i = 0; i < h.b_count; i++) {
        uint32_t off;
        bankHdr_t bh;
        memcpy(&off, data + base - (size_t) (h.b_count - i) * sizeof(uint32_t),
               sizeof(off));
        if (off > size - base || sizeof(bh) > size - base - off)
            return 0;
        memcpy(&bh, data + base + off, sizeof(bh));
        banks += sizeof(bh) + (size_t) bh.ch_count * sizeof(uint32_t);
        if (banks > size - base)
            return 0;
    }
    return 1;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void) argc; (void) argv;
    const char *tmp = getenv("TMPDIR");
    if (tmp == NULL || *tmp == '\0')
        tmp = "/tmp";
    snprintf(path, sizeof(path), "%s/fuzz_cps_XXXXXX", tmp);
    int fd = mkstemp(path);
    if (fd >= 0)
        close(fd);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL)
        return 0;
    fwrite(data, 1, size, f);
    fclose(f);

    if (cps_open(path) != 0)
        return 0;

    contact_t ct;
    channel_t ch;
    bankHdr_t bh;
    for (uint16_t i = 0; i < 64; i++)
        if (cps_readContact(&ct, i) != 0)
            break;
    for (uint16_t i = 0; i < 64; i++)
        if (cps_readChannel(&ch, i) != 0)
            break;
    for (uint16_t i = 0; i < 16; i++) {
        if (cps_readBankHeader(&bh, i) != 0)
            break;
        for (uint16_t j = 0; j < 16; j++)
            if (cps_readBankData(i, j) < 0)
                break;
    }

    if (!counts_fit_file(data, size)) {
        cps_close();
        return 0;
    }

    contact_t nc;
    memset(&nc, 0, sizeof(nc));
    strcpy(nc.name, "fuzz");
    channel_t nch;
    memset(&nch, 0, sizeof(nch));
    strcpy(nch.name, "fuzz");
    cps_insertContact(nc, 0);
    cps_insertChannel(nch, 1);
    cps_insertBankData(0, 0, 0);
    cps_writeContact(nc, 1);
    cps_writeChannel(nch, 0);
    bankHdr_t nb;
    memset(&nb, 0, sizeof(nb));
    strcpy(nb.name, "fuzz");
    cps_insertBankHeader(nb, 0);
    for (uint16_t i = 0; i < 8; i++)
        if (cps_readChannel(&ch, i) != 0)
            break;
    cps_close();
    return 0;
}
