// Fuzz the emulated-EEPROM (EEEP) driver over a flash image: the input's
// first bytes are the contents of a RAM-backed NOR flash partition (two
// erase pages), eeep_init() scans it for the active page and record chain,
// then the rest of the input is a stream of read/write operations issued
// through the public nvm_devRead()/nvm_devWrite() device interface.
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include "core/nvmem_access.h"
#include "core/nvmem_device.h"
#include "eeep.h"

#define PAGE_SIZE   1024
#define NUM_PAGES   2
#define FLASH_SIZE  (PAGE_SIZE * NUM_PAGES)

static uint8_t flash[FLASH_SIZE];

static int ram_read(const struct nvmDevice *dev, uint32_t addr, void *data,
                    size_t len)
{
    (void) dev;
    if (addr > FLASH_SIZE || len > FLASH_SIZE - addr)
        return -EINVAL;
    memcpy(data, flash + addr, len);
    return 0;
}

// NOR flash semantics: programming can only clear bits.
static int ram_write(const struct nvmDevice *dev, uint32_t addr,
                     const void *data, size_t len)
{
    (void) dev;
    if (addr > FLASH_SIZE || len > FLASH_SIZE - addr)
        return -EINVAL;
    const uint8_t *src = (const uint8_t *) data;
    for (size_t i = 0; i < len; i++)
        flash[addr + i] &= src[i];
    return 0;
}

static int ram_erase(const struct nvmDevice *dev, uint32_t addr, size_t size)
{
    (void) dev;
    if (addr > FLASH_SIZE || size > FLASH_SIZE - addr)
        return -EINVAL;
    memset(flash + addr, 0xFF, size);
    return 0;
}

static const struct nvmOps ram_ops = {
    .read = ram_read, .write = ram_write, .erase = ram_erase, .sync = NULL
};
static const struct nvmInfo ram_info = {
    .write_size = 1, .erase_size = PAGE_SIZE, .erase_cycles = 100000,
    .device_info = NVM_FLASH | NVM_WRITE | NVM_ERASE
};
static const struct nvmDevice ramDev = {
    .priv = NULL, .ops = &ram_ops, .info = &ram_info
};
static const struct nvmPartition parts[] = {
    { .offset = 0, .size = FLASH_SIZE }
};
static const struct nvmDescriptor areas[] = {
    { .name = "fuzz flash", .dev = &ramDev, .baseAddr = 0,
      .size = FLASH_SIZE, .nbPart = 1, .partitions = parts }
};
// Consumed by nvm_getDesc() in openrtx/src/core/nvmem_access.c.
const struct nvmTable nvmTab = { .areas = areas, .nbAreas = 1 };

EEEP_DEVICE_DEFINE(eeep)

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    memset(flash, 0xFF, sizeof(flash));
    size_t img = size < FLASH_SIZE ? size : FLASH_SIZE;
    memcpy(flash, data, img);
    data += img;
    size -= img;

    if (eeep_init(&eeep, 0, 0) < 0)
        return 0;

    // Ops: [op][addrLo][addrHi][len] (+ len data bytes for a write)
    while (size >= 4) {
        uint8_t op = data[0];
        uint16_t vaddr = (uint16_t)(data[1] | (data[2] << 8));
        size_t len = data[3];
        data += 4; size -= 4;

        if (op & 1) {
            if (len > size)
                len = size;
            nvm_devWrite(&eeep, vaddr, data, len);
            data += len; size -= len;
        } else {
            // Exact-size heap buffer, so ASan sees any overrun of 'len'.
            uint8_t *buf = (uint8_t *) malloc(len ? len : 1);
            nvm_devRead(&eeep, vaddr, buf, len);
            free(buf);
        }
    }
    eeep_terminate(&eeep);
    return 0;
}
