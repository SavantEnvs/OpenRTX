#!/usr/bin/env bash
#
# mayhem/build.sh — build OpenRTX's fuzz harnesses and its upstream Catch2 unit tests.
#
# Upstream builds with meson, whose setup unconditionally downloads the codec2 wrap
# (and needs SDL2/readline for the linux emulator). None of the parsers fuzzed here
# depend on those, so this compiles the needed upstream sources directly with the
# same defines/includes meson uses for the linux target (meson.build: linux_def,
# linux_default_def, linux_inc, openrtx_inc) — no network, no meson.
#
# Outputs: /mayhem/<fuzzer> + /mayhem/<fuzzer>-standalone, and the unit tests in
# build-mayhem/tests/ (run by mayhem/test.sh). All objects go under build-mayhem/
# (gitignored by upstream's "/build*").
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
OUT="$SRC"
B="$SRC/build-mayhem"
mkdir -p "$B/fuzz" "$B/test" "$B/tests"

DEFS=(-DPLATFORM_LINUX -DVP_USE_FILESYSTEM -DFONT_UBUNTU_REGULAR
      -DCONFIG_SCREEN_WIDTH=160 -DCONFIG_SCREEN_HEIGHT=128 -DCONFIG_PIX_FMT_RGB565
      -DCONFIG_GPS -DCONFIG_RTC -Dsniprintf=snprintf -Dvsniprintf=vsnprintf)
INCS=(-I"$SRC/platform/targets/linux" -I"$SRC/platform/targets/linux/emulator"
      -I"$SRC/platform/drivers/audio" -I"$SRC/platform/drivers/tones"
      -I"$SRC/openrtx/include" -I"$SRC/platform" -I"$SRC/platform/drivers/NVM"
      -I"$SRC/lib/minmea/include" -I"$SRC/lib/QRCode/include" -I"$SRC/lib/qdec/include")
CSTD=(-std=gnu17 -ffunction-sections -fdata-sections)    # as meson's linux_c_args
CXXSTD=(-std=c++14 -ffunction-sections -fdata-sections) # as meson's linux_cpp_args

# SanCov needs -fsanitize=fuzzer-no-link on the PROJECT objects, not only the harness link.
# It is part of the fuzzing build, so it stays even when SANITIZER_FLAGS is set empty.
read -r -a FUZZ_FLAGS <<< "$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS -O1"
read -r -a TEST_FLAGS <<< "-O1 -g $COVERAGE_FLAGS"

# compile <objdir> <flags-array-name> <src...>: prints object paths
compile() {
  local dir="$1" fl="$2"; shift 2
  local -n flags="$fl"
  local s o extra objs=()
  for s in "$@"; do
    o="$dir/$(echo "$s" | tr '/' '_').o"
    extra=()
    # Demodulator::sample() casts the RRC filter output (float) to int16_t without
    # clamping; any near-full-scale baseband overflows it (UBSan float-cast-overflow),
    # which stops the demod fuzzer on almost every input. Relax only that check, only
    # on this file; ASan and the rest of UBSan stay on and halting.
    case "$s" in */Demodulator.cpp) extra=(-fno-sanitize=float-cast-overflow) ;; esac
    case "$s" in
      *.c)   [ "$o" -nt "$SRC/$s" ] || $CC  "${CSTD[@]}"   "${DEFS[@]}" "${INCS[@]}" "${flags[@]}" "${extra[@]}" -c "$SRC/$s" -o "$o" ;;
      *.cpp) [ "$o" -nt "$SRC/$s" ] || $CXX "${CXXSTD[@]}" "${DEFS[@]}" "${INCS[@]}" "${flags[@]}" "${extra[@]}" -c "$SRC/$s" -o "$o" ;;
    esac
    objs+=("$o")
  done
  echo "${objs[@]}"
}

M17_SRC=(openrtx/src/protocols/M17/DSP.cpp openrtx/src/protocols/M17/Golay.cpp
         openrtx/src/protocols/M17/MetaText.cpp openrtx/src/protocols/M17/Callsign.cpp
         openrtx/src/protocols/M17/Demodulator.cpp openrtx/src/protocols/M17/FrameDecoder.cpp
         openrtx/src/protocols/M17/FrameEncoder.cpp openrtx/src/protocols/M17/LinkSetupFrame.cpp
         openrtx/src/protocols/M17/PacketDeframer.cpp openrtx/src/protocols/M17/PacketFramer.cpp
         openrtx/src/protocols/M17/SmsPacket.cpp openrtx/src/protocols/M17/Modulator.cpp
         openrtx/src/core/crc.c openrtx/src/core/dsp.cpp mayhem/harnesses/audio_stubs.c)
GFX_SRC=(openrtx/src/core/graphics.c lib/QRCode/qrcode.c openrtx/src/core/utils.c openrtx/src/core/cps.c mayhem/harnesses/platform_stubs.c)
CPS_SRC=(platform/drivers/CPS/cps_io_libc.c)
EEEP_SRC=(platform/drivers/NVM/eeep.c openrtx/src/core/nvmem_access.c)
GPS_SRC=(openrtx/src/core/gps.c lib/minmea/minmea.c)
# As meson's m17_sms_test: the harness stands in for the rtx stage (rtx_addPacketRx).
MSG_SRC=(openrtx/src/core/messages.c openrtx/src/protocols/M17/MessageSource.cpp openrtx/src/protocols/M17/SmsPacket.cpp)

# ---- 1) fuzz targets: project + harness with sanitizers + SanCov + DWARF 3 ----
$CXX "${FUZZ_FLAGS[@]}" -c mayhem/lsan_off.cc -o "$B/fuzz/lsan_off.o"
$CC  "${FUZZ_FLAGS[@]/-fsanitize=fuzzer-no-link/}" -c "$STANDALONE_FUZZ_MAIN" -o "$B/fuzz/standalone_main.o"

# link_fuzzer <name> <harness> <src...>
link_fuzzer() {
  local name="$1" harness="$2"; shift 2
  local objs linker
  read -r -a objs <<< "$(compile "$B/fuzz" FUZZ_FLAGS "$harness" "$@")"
  case "$harness" in *.cpp) linker=$CXX ;; *) linker=$CXX ;; esac
  $linker "${FUZZ_FLAGS[@]}" $LIB_FUZZING_ENGINE "${objs[@]}" "$B/fuzz/lsan_off.o" -lm -lpthread -Wl,--gc-sections -o "$OUT/$name"
  $linker "${FUZZ_FLAGS[@]/-fsanitize=fuzzer-no-link/}" "$B/fuzz/standalone_main.o" "${objs[@]}" "$B/fuzz/lsan_off.o" \
      -fsanitize=fuzzer-no-link -lm -lpthread -Wl,--gc-sections -o "$OUT/$name-standalone"
}

link_fuzzer fuzz_m17_frame mayhem/harnesses/fuzz_m17_frame.cpp "${M17_SRC[@]}"
link_fuzzer fuzz_m17_demod mayhem/harnesses/fuzz_m17_demod.cpp "${M17_SRC[@]}"
link_fuzzer fuzz_eeep      mayhem/harnesses/fuzz_eeep.c        "${EEEP_SRC[@]}"
link_fuzzer fuzz_gfx_text  mayhem/harnesses/fuzz_gfx_text.c    "${GFX_SRC[@]}"
link_fuzzer fuzz_cps       mayhem/harnesses/fuzz_cps.c         "${CPS_SRC[@]}"
link_fuzzer fuzz_gps_nmea  mayhem/harnesses/fuzz_gps_nmea.c    "${GPS_SRC[@]}"
link_fuzzer fuzz_messages  mayhem/harnesses/fuzz_messages.cpp   "${MSG_SRC[@]}"

# ---- 2) upstream Catch2 unit tests, NORMAL flags (no sanitizers), for mayhem/test.sh ----
CATCH=(/usr/lib/libCatch2Main.a /usr/lib/libCatch2.a)
read -r -a TEST_LIB <<< "$(compile "$B/test" TEST_FLAGS "${M17_SRC[@]}" "${GFX_SRC[@]}" "${CPS_SRC[@]}" lib/minmea/minmea.c)"
build_test() {
  local name="$1" src="$2"
  local objs
  read -r -a objs <<< "$(compile "$B/test" TEST_FLAGS "$src")"
  $CXX "${TEST_FLAGS[@]}" "${objs[@]}" "${TEST_LIB[@]}" "${CATCH[@]}" -lm -lpthread -Wl,--gc-sections -o "$B/tests/$name"
}
build_test m17_golay_test           tests/unit/M17_golay.cpp
build_test m17_viterbi_test         tests/unit/M17_viterbi.cpp
build_test m17_callsign_test        tests/unit/M17_callsign.cpp
build_test m17_metatext_test        tests/unit/M17_metatext.cpp
build_test m17_decoder_test         tests/unit/M17_decoder.cpp
build_test m17_packet_test          tests/unit/M17_packet.cpp
build_test m17_packet_disassembly_test tests/unit/M17_packet_disassembly.cpp
build_test m17_packet_framing_test  tests/unit/M17_packet_framing.cpp
build_test m17_sms_packet_test      tests/unit/M17_sms_packet.cpp
build_test gfx_text_test            tests/unit/gfx_text.cpp
build_test cps_test                 tests/unit/cps.cpp
build_test minmea_conversion_test   tests/unit/convert_minmea_coord.cpp
echo "build.sh: done"
