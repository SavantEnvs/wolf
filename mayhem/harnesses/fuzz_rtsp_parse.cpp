// Fuzz Wolf's RTSP message parser (src/moonlight-protocol/rtsp/parser.hpp): the bytes a Moonlight
// client sends on the RTSP TCP socket go through rtsp::parse(); a parsed packet is then serialised
// back with rtsp::to_string() as the server does for its replies.
#include <cstddef>
#include <cstdint>
#include <exception>
#include <helpers/logger.hpp>
#include <rtsp/parser.hpp>
#include <string_view>

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  // The parser logs (at error level) every message it rejects; keep the fuzzer output quiet.
  logs::init(logs::fatal);
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  try {
    auto pkt = rtsp::parse(std::string_view(reinterpret_cast<const char *>(data), size));
    if (pkt) {
      auto out = rtsp::to_string(*pkt);
      (void)out;
    }
  } catch (const std::exception &) {
    // rtsp::run_server catches std::exception per connection: a thrown exception is not a crash.
  }
  return 0;
}
