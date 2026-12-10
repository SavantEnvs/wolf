// Fuzz the ENet control-stream packet handling (src/moonlight-protocol/moonlight/control.hpp) the way
// run_control() in src/moonlight-server/control/control.cpp handles ENET_EVENT_TYPE_RECEIVE: the packet
// is exactly the bytes the client sent; an ENCRYPTED packet is length-checked with
// ControlEncryptedPacket::fits_in() and decrypted with the session's AES-GCM key, the decrypted
// payload's ControlPacket sub-type is read, and an INPUT_DATA payload goes to control::handle_input
// (src/moonlight-server/control/input_handler.cpp) exactly as run_control() passes it.
//
// The session is the one a client gets before any virtual device exists (tests/testRTSP.cpp's
// test_init_state). It is rebuilt for every input, because handle_input may hotplug devices into it.
// No ENet peer is connected (encrypt_and_send() then only logs), and creating a uinput device fails
// without /dev/uinput, as on a host without the module.
//
// The low bit of the first input byte picks the mode:
//   0: the rest is the raw ENet packet (header/length checks, GCM tag verification);
//   1: the rest is a plaintext control payload, sealed with encrypt_packet() under the session key (as a
//      paired client would) and then received and decrypted like mode 0, so the post-decrypt path runs.
// The copy is heap-allocated at its exact size, as ENet delivers it, so ASan catches any read past it.
#include <control/input_handler.hpp>
#include <crypto/crypto.hpp>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <helpers/logger.hpp>
#include <memory>
#include <moonlight/control.hpp>
#include <state/sessions.hpp>
#include <string>
#include <string_view>

using namespace moonlight::control;

// A fixed session key (hex, as stored in StreamSession::aes_key), like tests/testControl.cpp uses.
static const std::string aes_key = "0123456789ABCDEF0123456789ABCDEF";

static std::shared_ptr<wolf::core::events::EventBusType> event_bus;
static std::shared_ptr<wolf::core::events::App> app;

static wolf::core::events::StreamSession new_session() {
  return {.display_mode = {1920, 1080, 60},
          .audio_channel_count = 2,
          .event_bus = event_bus,
          .app = app,
          .aes_key = aes_key,
          .aes_iv = crypto::hex_to_str("01234567890", true),
          .rtsp_fake_ip = "00.11.22.33.44",
          .session_id = 1234,
          .ip = "127.0.0.1",
          .video_stream_port = 1234,
          .audio_stream_port = 1235,
          .control_stream_port = 1236};
}

static void receive(const char *data, size_t size) {
  if (size < sizeof(ControlPacket))
    return; // "[ENET] Dropping packet, too short for a header"
  auto type = ((const ControlPacket *)data)->type;
  (void)packet_type_to_str(type);
  if (type != pkts::ENCRYPTED)
    return;
  auto enc_pkt = (const ControlEncryptedPacket *)data;
  if (!enc_pkt->fits_in(size))
    return;
  auto decrypted = decrypt_packet(*enc_pkt, aes_key);
  // control.cpp reads the sub-type with no size check; the same here.
  auto sub_type = ((ControlPacket *)decrypted.data())->type;
  (void)packet_type_to_str(sub_type);
  (void)crypto::str_to_hex(decrypted);
  if (sub_type == pkts::INPUT_DATA) {
    auto session = new_session();
    immer::box<std::shared_ptr<ENetPeer>> enet_client = {std::shared_ptr<ENetPeer>{}};
    control::handle_input(session, enet_client, (pkts::INPUT_PKT *)decrypted.data());
  }
}

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  logs::init(logs::fatal);
  event_bus = std::make_shared<wolf::core::events::EventBusType>();
  app = std::make_shared<wolf::core::events::App>(wolf::core::events::App{
      .base = {}, .h264_gst_pipeline = "", .hevc_gst_pipeline = "", .opus_gst_pipeline = "", .runner = nullptr});
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1)
    return -1;
  const uint8_t mode = data[0] & 1;
  data++;
  size--;
  try {
    if (mode == 0) {
      std::unique_ptr<char[]> pkt(new char[size ? size : 1]);
      if (size)
        std::memcpy(pkt.get(), data, size);
      receive(pkt.get(), size);
    } else {
      // encrypt_packet() copies the ciphertext into the fixed MAX_PAYLOAD_SIZE payload array and the
      // client's payload length is a 16-bit field: a real client never sends more than that.
      if (size > MAX_PAYLOAD_SIZE)
        return -1;
      auto sealed = encrypt_packet(aes_key, 1, {reinterpret_cast<const char *>(data), size});
      auto full = sealed->full_size();
      std::unique_ptr<char[]> pkt(new char[full]);
      std::memcpy(pkt.get(), sealed.get(), full);
      receive(pkt.get(), full);
    }
  } catch (const std::runtime_error &) {
    // run_control catches std::runtime_error (bad GCM tag, OpenSSL errors) per packet; any other
    // exception would escape the control thread, so it is not caught here either.
  }
  return 0;
}
