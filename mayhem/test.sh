#!/usr/bin/env bash
#
# mayhem/test.sh — run OpenRTX's own Catch2 unit tests (tests/unit/*.cpp), built by
# mayhem/build.sh with normal flags into build-mayhem/tests/. They assert decoded
# values (Golay/Viterbi known answers, M17 frame/packet/SMS round trips, callsign and
# meta-text decoding, text layout metrics, codeplug read-back, NMEA conversion).
# Counts are Catch2 assertions from its JUnit report; a binary that produces no
# report (crash, neutered program) counts as one failure.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"
: "${SRC:=/mayhem}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

TESTS=(m17_golay_test m17_viterbi_test m17_callsign_test m17_metatext_test m17_decoder_test
       m17_packet_test m17_packet_disassembly_test m17_packet_framing_test m17_sms_packet_test
       gfx_text_test cps_test minmea_conversion_test)

passed=0 failed=0 skipped=0
work="$(mktemp -d "${TMPDIR:-/tmp}/openrtx-tests.XXXXXX")"
for t in "${TESTS[@]}"; do
  bin="build-mayhem/tests/$t"
  if [ ! -x "$bin" ]; then
    echo "MISSING test binary $bin (build.sh should have built it)" >&2
    failed=$((failed + 1)); continue
  fi
  # cps_test writes its codeplugs to /tmp; run each test from a scratch dir.
  (cd "$work" && "$SRC/$bin" -r junit) > "$work/$t.xml" 2> "$work/$t.err"
  rc=$?
  line="$(grep -m1 '<testsuite ' "$work/$t.xml" || true)"
  if [ -z "$line" ]; then
    echo "FAIL $t: no report (exit $rc)"; failed=$((failed + 1)); continue
  fi
  get() { echo "$line" | sed -n "s/.* $1=\"\([0-9]*\)\".*/\1/p"; }
  n=$(get tests); f=$(( $(get failures) + $(get errors) )); s=$(get skipped)
  p=$(( n - f - s ))
  [ "$rc" -ne 0 ] && [ "$f" -eq 0 ] && f=1
  echo "$t: $p passed, $f failed, $s skipped (exit $rc)"
  passed=$((passed + p)); failed=$((failed + f)); skipped=$((skipped + s))
done
rm -rf "$work"
emit_ctrf "catch2" "$passed" "$failed" "$skipped"
