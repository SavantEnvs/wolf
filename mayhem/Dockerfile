# syntax=docker/dockerfile:1.7
#
# Commit image for games-on-whales/wolf: builds Wolf's client-facing protocol code (RTSP parser,
# Moonlight pairing + crypto, Docker API JSON converters) with fuzz harnesses and upstream's
# crypto/pairing Catch2 suite.
#
#   DOCKER_BUILDKIT=1 docker build -f mayhem/Dockerfile --build-arg COMMIT=$(git rev-parse HEAD) -t wolf .
FROM ghcr.io/savantenvs/base:20261023

ARG COMMIT
ARG REPO_URL
ARG SOURCE_DATE_EPOCH
ARG SANITIZER_FLAGS
ARG COVERAGE_FLAGS=
ARG MAYHEM_JOBS=

# apt dependencies (pinned through SOURCE_DATE_EPOCH when set): Boost (log/json/thread/property_tree/
# locale), OpenSSL, range-v3 0.12.0 (the version upstream fetches), Catch2 3 for the test suite, and for
# the server-side control/RTSP code: GStreamer headers + libs (core/virtual-display.hpp includes
# <gst/gst.h>) and libevdev (inputtino's uinput backend); for the TOML config loader also libpci + libdrm
# (platforms/hw_linux.cpp) and libcurl (the Docker API client the Docker runner links).
USER root
RUN [ -n "$SOURCE_DATE_EPOCH" ] && repro-sources-list.sh || true ; \
    apt-get update && apt-get install -yq --no-install-recommends \
      libboost-dev libboost-log-dev libboost-json-dev libboost-thread-dev libboost-filesystem-dev \
      libboost-locale-dev libssl-dev librange-v3-dev catch2 ca-certificates curl pkgconf \
      libgstreamer1.0-dev libgstreamer-plugins-base1.0-dev libevdev-dev \
      libpci-dev libdrm-dev libcurl4-openssl-dev \
 && rm -rf /var/lib/apt/lists/*

# Header-only libraries upstream pulls with CMake FetchContent, at upstream's pinned versions
# (src/core/.../helpers/CMakeLists.txt, src/moonlight-protocol/CMakeLists.txt, src/core/CMakeLists.txt), cached under
# /opt/toolchains/deps so build.sh runs offline (SPEC §6.2 item 19).
ARG FMT_VER=11.1.4
ARG FMT_SHA256=ac366b7b4c2e9f0dde63a59b3feb5ee59b67974b14ee5dc9ea8ad78aa2c1ee1e
ARG PEGLIB_VER=1.8.5
ARG PEGLIB_SHA256=2813f7ffdeb570959b879ce2bf3921bf4f2edc0d9f1568c4429eceadff9ab114
ARG IMMER_REV=e02cbd795e9424a8405a8cb01f659ad61c0cbbc7
ARG IMMER_SHA256=f894a66ddc4e412e9a74017e93b7e8ac81150247d7b9d253c7c054a6db30dce2
ARG INPUTTINO_REV=fd136cfe492b4375b4507718bcca1f044588fc6f
ARG INPUTTINO_SHA256=f5d84306ec2ce5022da1af900945ca69ae145a368a62c54443caf47857f9c2f0
ARG EVENTBUS_REV=abb3a48b3548a9ca7624a86f7e8ddb54804a4c3d
ARG EVENTBUS_SHA256=d47951994e666182dddc14204f58a71627292c37c1f169ff30fe2178cbe5e308
ARG RFL_VER=0.21.0
ARG RFL_SHA256=007d6e44a750785cb4c94dc29f307119abde679e4b09fb72b9b5c3f0f067cab2
ARG ENET_REV=44c85e16279553d9c052e572bcbfcd745fb74abf
ARG ENET_SHA256=9009b96e32c72b138294e0b406d23f243895b805e969524fa8ce8379f2ec3d37
ARG TOMLPP_VER=3.4.0
ARG TOMLPP_SHA256=8517f65938a4faae9ccf8ebb36631a38c1cadfb5efa85d9a72e15b9e97d25155
RUN set -eux; fetch() { \
      d="$1"; url="$2"; sum="$3"; mkdir -p "$d/src"; curl -fsSL -o /tmp/dep.tgz "$url"; \
      echo "$sum  /tmp/dep.tgz" | sha256sum -c -; tar -xzf /tmp/dep.tgz --strip-components=1 -C "$d/src"; \
      rm -f /tmp/dep.tgz; }; \
    D=/opt/toolchains/deps; \
    fetch "$D/fmt-${FMT_VER}" "https://github.com/fmtlib/fmt/archive/refs/tags/${FMT_VER}.tar.gz" "$FMT_SHA256"; \
    cp -r "$D/fmt-${FMT_VER}/src/include" "$D/fmt-${FMT_VER}/include"; \
    fetch "$D/peglib-${PEGLIB_VER}" "https://github.com/yhirose/cpp-peglib/archive/refs/tags/v${PEGLIB_VER}.tar.gz" "$PEGLIB_SHA256"; \
    mkdir -p "$D/peglib-${PEGLIB_VER}/include" && cp "$D/peglib-${PEGLIB_VER}/src/peglib.h" "$D/peglib-${PEGLIB_VER}/include/"; \
    fetch "$D/immer-e02cbd79" "https://github.com/arximboldi/immer/archive/${IMMER_REV}.tar.gz" "$IMMER_SHA256"; \
    mkdir -p "$D/immer-e02cbd79/include" && cp -r "$D/immer-e02cbd79/src/immer" "$D/immer-e02cbd79/include/"; \
    fetch "$D/inputtino-fd136cf" "https://github.com/games-on-whales/inputtino/archive/${INPUTTINO_REV}.tar.gz" "$INPUTTINO_SHA256"; \
    cp -r "$D/inputtino-fd136cf/src/include" "$D/inputtino-fd136cf/include"; \
    cp -r "$D/inputtino-fd136cf/src/src/uinput/include/." "$D/inputtino-fd136cf/include/"; \
    fetch "$D/eventbus-abb3a48" "https://github.com/games-on-whales/eventbus/archive/${EVENTBUS_REV}.tar.gz" "$EVENTBUS_SHA256"; \
    cp -r "$D/eventbus-abb3a48/src/eventbus/include" "$D/eventbus-abb3a48/include"; \
    fetch "$D/reflect-cpp-${RFL_VER}" "https://github.com/getml/reflect-cpp/archive/refs/tags/v${RFL_VER}.tar.gz" "$RFL_SHA256"; \
    cp -r "$D/reflect-cpp-${RFL_VER}/src/include" "$D/reflect-cpp-${RFL_VER}/include"; \
    fetch "$D/enet-44c85e1" "https://github.com/cgutman/enet/archive/${ENET_REV}.tar.gz" "$ENET_SHA256"; \
    cp -r "$D/enet-44c85e1/src/include" "$D/enet-44c85e1/include"; \
    fetch "$D/tomlplusplus-${TOMLPP_VER}" "https://github.com/marzer/tomlplusplus/archive/refs/tags/v${TOMLPP_VER}.tar.gz" "$TOMLPP_SHA256"; \
    cp -r "$D/tomlplusplus-${TOMLPP_VER}/src/include" "$D/tomlplusplus-${TOMLPP_VER}/include"; \
    chmod -R a+rX,a-w "$D"

# The compiled dependencies of the server code, prebuilt once, uninstrumented, with DWARF 3 so backtraces
# show their /opt/toolchains/deps/.../src paths: ENet (cgutman's fork, upstream's pin), inputtino's
# uinput/uhid backend (the sources upstream's CMake globs for Linux) and reflect-cpp's core + TOML sources
# (what upstream's reflect-cpp build compiles with REFLECTCPP_TOML).
RUN set -eux; D=/opt/toolchains/deps; chmod -R u+w "$D"; \
    E="$D/enet-44c85e1"; mkdir -p "$E/lib" /tmp/o; \
    for f in callbacks compress host list packet peer protocol unix; do \
      clang -O1 -g -gdwarf-3 -DHAS_SOCKLEN_T=1 -DHAS_FCNTL=1 -DHAS_IOCTL=1 -DHAS_POLL=1 -DHAS_GETADDRINFO=1 \
        -DHAS_GETNAMEINFO=1 -DHAS_INET_PTON=1 -DHAS_INET_NTOP=1 -DHAS_MSGHDR_FLAGS=1 \
        -I"$E/src/include" -c "$E/src/$f.c" -o "/tmp/o/$f.o"; done; \
    ar rcs "$E/lib/libenet.a" /tmp/o/*.o; rm -rf /tmp/o; \
    I="$D/inputtino-fd136cf"; mkdir -p "$I/lib" /tmp/o; \
    for f in "$I"/src/src/uinput/*.cpp "$I/src/src/uhid/joypad_ps5.cpp"; do \
      clang++ -std=c++20 -O1 -g -gdwarf-3 -I"$I/src/include" -I"$I/src/src/uinput/include" -I"$I/src/src/uhid/include" \
        $(pkg-config --cflags libevdev) -c "$f" -o "/tmp/o/$(basename "$(dirname "$f")")_$(basename "${f%.*}").o"; done; \
    ar rcs "$I/lib/libinputtino.a" /tmp/o/*.o; rm -rf /tmp/o; \
    R="$D/reflect-cpp-0.21.0"; mkdir -p "$R/lib" /tmp/o; \
    for f in reflectcpp reflectcpp_toml; do \
      clang++ -std=c++20 -O1 -g -gdwarf-3 -I"$R/src/include" -I"$R/src/src" -I"$D/tomlplusplus-3.4.0/include" \
        -c "$R/src/src/$f.cpp" -o "/tmp/o/$f.o"; done; \
    ar rcs "$R/lib/libreflectcpp.a" /tmp/o/*.o; rm -rf /tmp/o; \
    chmod -R a+rX,a-w "$D"

USER mayhem
WORKDIR /mayhem
COPY --chown=2000:2000 . /mayhem

RUN if [ -x /opt/mayhem/ccache/prefill ]; then /opt/mayhem/ccache/prefill bash mayhem/build.sh; \
    else bash mayhem/build.sh; fi

RUN if [ -f mayhem/test.sh ]; then bash mayhem/test.sh; else echo "no mayhem/test.sh"; fi

LABEL org.opencontainers.image.source="${REPO_URL}" \
      org.opencontainers.image.revision="${COMMIT}" \
      rlenv.tier="commit" \
      rlenv.source_date_epoch="${SOURCE_DATE_EPOCH}" \
      rlenv.user="mayhem"

USER mayhem
WORKDIR /mayhem
