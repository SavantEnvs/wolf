// Fuzz Wolf's RTSP server connection (src/moonlight-server/rtsp/net.hpp) on a real loopback socket:
// the input is everything a client sends on one RTSP connection before closing its write side.
// rtsp::tcp_connection::start() reads it with receive_message(), which reassembles the message by its
// "Content-length:" header (std::stoi on client bytes, changed in 871bc2bb), then rtsp::parse(), the
// session lookup, rtsp::commands::message_handler (OPTIONS/DESCRIBE/SETUP/ANNOUNCE/PLAY) and
// rtsp::to_string for the reply, exactly as tcp_server::handle_accept() runs it.
//
// The session is the one tests/testRTSP.cpp uses (test_init_state()); it is never modified. The
// io_context, acceptor and client socket are set up per input and torn down after it, so no
// connection state carries over. Exceptions escape just as they would escape io_context.run() in
// rtsp::run_server(), which logs std::exception and resumes; so std::exception is caught here.
#include <boost/asio.hpp>
#include <crypto/crypto.hpp>
#include <cstddef>
#include <cstdint>
#include <array>
#include <exception>
#include <helpers/logger.hpp>
#include <memory>
#include <rtsp/net.hpp>
#include <string>

using boost::asio::ip::tcp;

static state::SessionsAtoms sessions;

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  logs::init(logs::fatal);
  wolf::core::events::StreamSession session = {
      .display_mode = {1920, 1080, 60},
      .audio_channel_count = 2,
      .event_bus = std::make_shared<wolf::core::events::EventBusType>(),
      .app = std::make_shared<wolf::core::events::App>(wolf::core::events::App{
          .base = {}, .h264_gst_pipeline = "", .hevc_gst_pipeline = "", .opus_gst_pipeline = "", .runner = nullptr}),
      .aes_key = crypto::hex_to_str("9d804e47a6aa6624b7d4b502b32cc522", true),
      .aes_iv = crypto::hex_to_str("01234567890", true),
      .rtsp_fake_ip = "00.11.22.33.44",
      .session_id = 1234,
      .ip = "127.0.0.1",
      .video_stream_port = 1234,
      .audio_stream_port = 1235,
      .control_stream_port = 1236};
  sessions = std::make_shared<immer::atom<immer::vector<wolf::core::events::StreamSession>>>(
      immer::vector<wolf::core::events::StreamSession>{session});
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  boost::asio::io_context ioc;
  tcp::acceptor acceptor(ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
  tcp::socket client(ioc);
  client.connect(acceptor.local_endpoint());
  auto conn = rtsp::tcp_connection::create(ioc, sessions);
  acceptor.accept(conn->socket());

  // The client writes asynchronously, in the same io_context as the server, so an input larger than
  // the socket buffers is still delivered; then it half-closes, as Moonlight does after a request.
  std::string request(reinterpret_cast<const char *>(data), size);
  boost::asio::async_write(client, boost::asio::buffer(request), [&client](auto, auto) {
    boost::system::error_code ec;
    client.shutdown(tcp::socket::shutdown_send, ec);
  });
  // The server writes its reply only after the whole request went through receive_message, parse,
  // message_handler and to_string, or closes without one (unknown session). Either way the input is
  // done when the client sees the first reply bytes or EOF. Waiting longer would only wait out
  // receive_message's own 2.5 s deadline timer, which its error path leaves armed (and which the
  // client never needs: it has already half-closed).
  std::array<char, 4096> reply;
  client.async_read_some(boost::asio::buffer(reply), [&ioc](auto, auto) { ioc.stop(); });

  try {
    conn->start();
    ioc.run();
  } catch (const std::exception &) {
  }
  return 0;
}
