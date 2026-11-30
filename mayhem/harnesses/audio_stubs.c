// No-op audio path/stream layer. The M17 Demodulator/Modulator reference the
// audio hardware abstraction (core/audio_path.h, core/audio_stream.h) only in
// their start/stop/update paths that move samples from the ADC; the fuzzers and
// tests drive Demodulator::sample() directly, so no audio device exists here.
#include <stddef.h>
#include "core/audio_path.h"
#include "core/audio_stream.h"

pathId audioPath_request(enum AudioSource source, enum AudioSink sink,
                         enum AudioPriority prio)
{ (void) source; (void) sink; (void) prio; return -1; }
enum PathStatus audioPath_getStatus(const pathId id)
{ (void) id; return PATH_CLOSED; }
void audioPath_release(const pathId id) { (void) id; }
streamId audioStream_start(const pathId path, stream_sample_t * const buf,
                           const size_t length, const uint32_t sampleRate,
                           const uint8_t mode)
{ (void) path; (void) buf; (void) length; (void) sampleRate; (void) mode; return -1; }
void audioStream_stop(const streamId id) { (void) id; }
void audioStream_terminate(const streamId id) { (void) id; }
dataBlock_t inputStream_getData(streamId id)
{ (void) id; dataBlock_t b = { NULL, 0 }; return b; }
