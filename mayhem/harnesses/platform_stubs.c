// No-op display driver and platform info (interfaces/display.h). graphics.c draws into its own
// framebuffer and only hands it to the display in gfx_init/gfx_render*, which
// the text fuzzer and the gfx unit test never call; there is no screen here.
#include <stdint.h>
#include "interfaces/display.h"

void display_init(void) { }
void display_terminate(void) { }
void display_renderRows(uint8_t startRow, uint8_t endRow, void *fb)
{ (void) startRow; (void) endRow; (void) fb; }
void display_render(void *fb) { (void) fb; }

// cps.c (the CTCSS table utils.c needs) also holds cps_getDefaultChannel(),
// which asks the platform for its band limits.
#include "interfaces/platform.h"
static const hwInfo_t hwInfo = { 0 };
const hwInfo_t *platform_getHwInfo(void) { return &hwInfo; }
