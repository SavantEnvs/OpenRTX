// Fuzz the GPS task with an NMEA stream: a gpsDevice whose getSentence op
// returns successive newline-separated lines of the input (like the serial
// GPS drivers do) is polled with gps_task(), which parses each sentence with
// minmea and updates the radio state (position, satellites, time).
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <pthread.h>
#include "core/gps.h"
#include "core/state.h"
#include "interfaces/platform.h"

// gps.c reads/writes the global radio state; the full state.c pulls in the
// whole firmware (settings, NVM, threads), so the harness owns the two
// globals and resets them per input.
state_t state;
pthread_mutex_t state_mutex = PTHREAD_MUTEX_INITIALIZER;

void platform_setTime(datetime_t t) { (void) t; }

struct cursor { const uint8_t *p; size_t n; };

static void gps_en(void *priv) { (void) priv; }

static int gps_sentence(void *priv, char *buf, const size_t bufSize)
{
    struct cursor *c = (struct cursor *) priv;
    if (c->n == 0)
        return -1;
    size_t len = 0;
    while (len < c->n && c->p[len] != '\n')
        len++;
    size_t consumed = len < c->n ? len + 1 : len;
    if (len >= bufSize)
        len = bufSize - 1;
    memcpy(buf, c->p, len);
    buf[len] = '\0';
    c->p += consumed;
    c->n -= consumed;
    return (int) len;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    memset(&state, 0, sizeof(state));
    state.settings.gps_enabled = true;
    state.settings.gpsSetTime = true;

    struct cursor c = { data, size };
    struct gpsDevice dev = { &c, gps_en, gps_en, gps_sentence };
    while (c.n > 0)
        gps_task(&dev);

    // Reset gps.c's static state so the next input starts from the same
    // place. The RTC-sync latch (rtcSyncDone) is only cleared by syncRtc()
    // when a valid RMC fix arrives with gpsSetTime off, so feed one fixed RMC
    // sentence (valid checksum, status A) while the GPS is still enabled; then
    // turn the GPS off so the task's static enable flag returns to false.
    static const char rmc[] =
        "$GPRMC,081836,A,3751.65,S,14507.36,E,000.0,360.0,130998,011.3,E*62";
    state.settings.gps_enabled = true;
    state.settings.gpsSetTime = false;
    struct cursor r = { (const uint8_t *) rmc, sizeof(rmc) - 1 };
    struct gpsDevice rdev = { &r, gps_en, gps_en, gps_sentence };
    gps_task(&rdev);

    state.settings.gps_enabled = false;
    gps_task(&rdev);
    return 0;
}
