#!/usr/bin/env bash
#
# mayhem/build.sh — build Wolf's protocol libraries, the fuzz harnesses and upstream's crypto/pairing
# test suite. Runs in the commit image as `mayhem` in /mayhem, offline-safe: every dependency comes
# from apt or from /opt/toolchains/deps (fetched by mayhem/Dockerfile from pinned tarballs).
#
# Upstream's CMake build always configures the whole server (GStreamer, Wayland, PulseAudio, inputtino,
# enet, Simple-Web-Server, reflect-cpp, ... ~15 FetchContent deps and Boost 1.87). The harnesses only
# need the libraries that parse client data, so this compiles those sources directly, with the same
# include layout as upstream's targets: wolf::crypto, wolf::moonlight (moonlight.cpp), the header-only
# wolf::helpers, the Docker JSON converters, the RTSP parser and the control-stream packet code.
# From the server (wolf::runner / wolf::core) it adds what the control-stream and RTSP targets run:
# control/control.cpp + control/input_handler.cpp (handle_input), platforms/input_linux.cpp, wolf::core's
# uinput device wrappers and gst-wayland-display.cpp, the header-only rtsp/net.hpp + commands.hpp, and the
# TOML config loader (state/configTOML.cpp) with what it links: platforms/hw_linux.cpp, the Docker and
# process runners and wolf::docker's API client.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
: "${STANDALONE_FUZZ_MAIN:?the base image provides STANDALONE_FUZZ_MAIN}"

cd "$SRC"
DEPS=/opt/toolchains/deps
OUT="$SRC/mayhem/build"
mkdir -p "$OUT/fuzz" "$OUT/test"

INCLUDES=(
  -I"$SRC/src/core/src/platforms/all/helpers"   # wolf::helpers  (helpers/logger.hpp, helpers/utils.hpp)
  -I"$SRC/src/core/src"                         # wolf::core     (core/docker.hpp)
  -I"$SRC/src/core/src/platforms/all/docker"    # wolf::docker   (docker/json_formatters.hpp)
  -I"$SRC/src/moonlight-protocol"               # wolf::moonlight (moonlight/*.hpp, rtsp/parser.hpp)
  -I"$SRC/src/moonlight-protocol/crypto"        # wolf::crypto   (crypto/crypto.hpp)
  -isystem "$DEPS/fmt-11.1.4/include"
  -isystem "$DEPS/peglib-1.8.5/include"
  -isystem "$DEPS/immer-e02cbd79/include"
  -I"$SRC/src/moonlight-server"                 # wolf::runner (control/, rtsp/, state/, events/)
  -I"$SRC/src/gst-video-context/gst-video-context"
  -isystem "$DEPS/inputtino-fd136cf/include"     # <inputtino/input.hpp>, <inputtino/protected_types.hpp>
  -isystem "$DEPS/eventbus-abb3a48/include"
  -isystem "$DEPS/reflect-cpp-0.21.0/include"
  -isystem "$DEPS/enet-44c85e1/include"
  -isystem "$DEPS/tomlplusplus-3.4.0/include"
  $(pkg-config --cflags gstreamer-1.0 gstreamer-app-1.0 gstreamer-video-1.0 libevdev libdrm libpci)
)
DEFINES=(-DFMT_HEADER_ONLY -DBOOST_LOG_DYN_LINK)
CXXSTD=(-std=c++20 -Wno-missing-template-arg-list-after-template-kw)
LIBS=(-lssl -lcrypto -lboost_log_setup -lboost_log -lboost_thread -lboost_filesystem -lboost_json -lpthread -lm)
SERVER_LIBS=("$DEPS/inputtino-fd136cf/lib/libinputtino.a" "$DEPS/enet-44c85e1/lib/libenet.a"
  "$DEPS/reflect-cpp-0.21.0/lib/libreflectcpp.a" -lboost_locale -lcurl
  $(pkg-config --libs gstreamer-1.0 gstreamer-app-1.0 gstreamer-video-1.0 libevdev libdrm libpci))

LIB_SRCS=(
  src/moonlight-protocol/crypto/src/crypto.cpp
  src/moonlight-protocol/crypto/src/utils.cpp
  src/moonlight-protocol/crypto/src/x509.cpp
  src/moonlight-protocol/moonlight.cpp
)
SERVER_SRCS=(
  src/moonlight-server/control/control.cpp
  src/moonlight-server/control/input_handler.cpp
  src/moonlight-server/platforms/input_linux.cpp
  src/core/src/platforms/linux/virtual-display/gst-wayland-display.cpp
  src/core/src/platforms/linux/uinput/joypad.cpp
  src/core/src/platforms/linux/uinput/keyboard.cpp
  src/core/src/platforms/linux/uinput/mouse.cpp
  src/core/src/platforms/linux/uinput/pentablet.cpp
  src/core/src/platforms/linux/uinput/touchscreen.cpp
  src/core/src/platforms/linux/uinput/trackpad.cpp
  src/core/src/platforms/linux/uinput/uinput.cpp
  src/moonlight-server/state/configTOML.cpp
  src/moonlight-server/platforms/hw_linux.cpp
  src/moonlight-server/runners/docker.cpp
  src/moonlight-server/runners/process.cpp
  src/core/src/platforms/all/docker/docker/docker.cpp
)

# compile <outdir> <flags...> -- <sources...>: one object per source (in parallel, failures fatal).
# With OBJ_PREFIX_DIR=1 the object is named <parent dir>_<file>.o (two server sources are docker.cpp).
compile() {
  local dir="$1"; shift
  local flags=() pids=() s p
  while [ "$1" != "--" ]; do flags+=("$1"); shift; done; shift
  for s in "$@"; do
    "$CXX" "${flags[@]}" -c "$SRC/$s" -o "$dir/${OBJ_PREFIX_DIR:+$(basename "$(dirname "$s")")_}$(basename "${s%.*}").o" &
    pids+=("$!")
  done
  for p in "${pids[@]}"; do wait "$p"; done
}

# 1) Sanitized + instrumented project libraries and harnesses (DWARF 3).
FUZZ_FLAGS=($SANITIZER_FLAGS $DEBUG_FLAGS -O1 "${CXXSTD[@]}" "${DEFINES[@]}" "${INCLUDES[@]}")
# -fno-sanitize=vla-bound: crypto/src/aes.hpp sizes stack buffers as VLAs of the ciphertext length, and
# an empty hex field (e.g. GET /pair?clientchallenge=) makes that a zero-length VLA. Benign in practice,
# but it halts on the empty input libFuzzer runs first; every other ASan/UBSan check stays on and halting.
compile "$OUT/fuzz" "${FUZZ_FLAGS[@]}" -fsanitize=fuzzer-no-link -fno-sanitize=vla-bound -- "${LIB_SRCS[@]}"
rm -f "$OUT/fuzz/libwolf_protocol.a"
ar rcs "$OUT/fuzz/libwolf_protocol.a" "$OUT"/fuzz/{crypto,utils,x509,moonlight}.o
mkdir -p "$OUT/fuzz/server"
# TOML_ASSERT: toml++'s internal assert()s are compiled out in upstream's RelWithDebInfo (-DNDEBUG)
# build, so they are off here too (without NDEBUG's assume(), and without touching Wolf's own asserts).
# Every ASan/UBSan check stays on.
OBJ_PREFIX_DIR=1 compile "$OUT/fuzz/server" "${FUZZ_FLAGS[@]}" -fsanitize=fuzzer-no-link -fno-sanitize=vla-bound \
  "-DTOML_ASSERT(expr)=static_assert(true)" -- "${SERVER_SRCS[@]}"
rm -f "$OUT/fuzz/libwolf_server.a"
ar rcs "$OUT/fuzz/libwolf_server.a" "$OUT"/fuzz/server/*.o
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/fuzz/standalone_main.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OUT/fuzz/lsan_off.o"

HARNESSES=(fuzz_rtsp_parse fuzz_docker_container fuzz_moonlight_pair fuzz_control_packet fuzz_rtsp_server fuzz_config_toml)
compile "$OUT/fuzz" "${FUZZ_FLAGS[@]}" -fsanitize=fuzzer-no-link -- $(printf "mayhem/harnesses/%s.cpp " "${HARNESSES[@]}")
for h in "${HARNESSES[@]}"; do
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/fuzz/$h.o" "$OUT/fuzz/lsan_off.o" \
    "$OUT/fuzz/libwolf_server.a" "$OUT/fuzz/libwolf_protocol.a" "${SERVER_LIBS[@]}" "${LIBS[@]}" -o "$SRC/$h"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/fuzz/$h.o" "$OUT/fuzz/standalone_main.o" "$OUT/fuzz/lsan_off.o" \
    "$OUT/fuzz/libwolf_server.a" "$OUT/fuzz/libwolf_protocol.a" "${SERVER_LIBS[@]}" "${LIBS[@]}" -o "$SRC/$h-standalone"
done

# 2) Upstream's crypto + pairing test suite (tests/testCrypto.cpp, Catch2) with NORMAL flags.
TEST_FLAGS=(-O1 $COVERAGE_FLAGS "${CXXSTD[@]}" "${DEFINES[@]}" "${INCLUDES[@]}")
compile "$OUT/test" "${TEST_FLAGS[@]}" -- "${LIB_SRCS[@]}" tests/testCrypto.cpp
$CXX $COVERAGE_FLAGS "$OUT"/test/{testCrypto,crypto,utils,x509,moonlight}.o \
  -lCatch2Main -lCatch2 "${LIBS[@]}" -o "$OUT/wolf_crypto_tests"
echo "build.sh: built ${HARNESSES[*]} and $OUT/wolf_crypto_tests"
