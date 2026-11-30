// Fuzz the text layout/rendering code of the graphics library with arbitrary
// strings (on air these come from M17 SMS, meta text and callsigns shown on
// screen): gfx_printBuffer, gfx_printBufferClipped, gfx_measureText,
// gfx_scrollOffsetForCursor, gfx_getTextWidth and gfx_print.
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "core/graphics.h"

static volatile int sink;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8)
        return -1;
    // fontSize_t is an enum: only in-range values are valid API input.
    fontSize_t font = (fontSize_t)(data[0] % FONT_SIZE_NUM);
    textAlign_t align = (textAlign_t)(data[1] % 3);
    point_t start = { (int16_t)(int8_t)data[2] + CONFIG_SCREEN_WIDTH / 2,
                      (int16_t)(int8_t)data[3] + CONFIG_SCREEN_HEIGHT / 2 };
    uint16_t max_x = data[4];
    size_t cursor = data[5];
    int16_t clip_top = (int8_t)data[6];
    int16_t clip_bot = (int16_t)(clip_top + data[7]);
    data += 8; size -= 8;

    char *str = (char *) malloc(size + 1);
    memcpy(str, data, size);
    str[size] = '\0';

    color_t white = { 255, 255, 255, 255 };
    point_t p = gfx_printBuffer(start, font, align, white, str);
    sink += p.x + p.y;
    p = gfx_printBufferClipped(start, font, align, white, str, max_x,
                               clip_top, clip_bot);
    sink += p.x + p.y;
    sink += gfx_measureText(font, str, (uint16_t) start.x, max_x, SIZE_MAX);
    sink += gfx_measureText(font, str, (uint16_t) start.x, max_x, cursor);
    sink += gfx_scrollOffsetForCursor(font, str, cursor, (uint16_t) start.x,
                                      max_x, (int16_t)(clip_bot - clip_top));
    sink += gfx_getTextWidth(font, str);
    p = gfx_print(start, font, align, white, "%s", str);
    sink += p.x;

    free(str);
    return 0;
}
