// Fuzz the Moonlight pairing protocol (src/moonlight-protocol/moonlight.cpp, crypto/, x509.cpp) the way
// the HTTP /pair endpoint drives it (src/moonlight-server/rest/endpoints.hpp, pair_phase1..4).
//
// The input holds the client-controlled query parameters of the four pairing requests, one per line:
//   salt \n clientcert \n clientchallenge \n serverchallengeresp \n clientpairingsecret
// (the PIN is the one the user typed on the server; it is fixed here, as the event-bus handler in
// tests/testMoonlight.cpp fixes it). The server certificate and key are generated once in
// LLVMFuzzerInitialize and never change; the server secret/challenge are fixed so that each input's
// result depends only on that input (the server picks them with crypto::random()).
#include <crypto/crypto.hpp>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <moonlight/protocol.hpp>
#include <string>
#include <string_view>
#include <vector>

static std::string server_pem;
static std::string server_pkey;
static std::string server_cert_signature;

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  auto pkey = x509::generate_key();
  auto cert = x509::generate_x509(pkey);
  server_pem = x509::get_cert_pem(cert);
  server_pkey = x509::get_pkey_content(pkey);
  server_cert_signature = x509::get_cert_signature(cert);
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  std::string_view in(reinterpret_cast<const char *>(data), size);
  std::vector<std::string> f;
  while (f.size() < 4) {
    auto nl = in.find('\n');
    if (nl == std::string_view::npos)
      break;
    f.emplace_back(in.substr(0, nl));
    in.remove_prefix(nl + 1);
  }
  f.emplace_back(in);
  f.resize(5);
  const std::string &salt = f[0], &client_cert_hex = f[1], &client_challenge = f[2],
                    &server_challenge_resp = f[3], &client_pairing_secret = f[4];

  const std::string pin = "1234";
  const std::string server_secret(16, '\x5a');
  const std::string server_challenge(16, '\xa5');

  try {
    // phase 1: GET /pair?phrase=getservercert&salt=..&clientcert=..
    auto [xml1, aes_key] = moonlight::pair::get_server_cert(pin, salt, server_pem);
    auto client_cert_str = crypto::hex_to_str(client_cert_hex, true);
    // phase 2: GET /pair?clientchallenge=..
    auto [xml2, secrets] = moonlight::pair::send_server_challenge(aes_key, client_challenge, server_cert_signature,
                                                                  server_secret, server_challenge);
    // phase 3: GET /pair?serverchallengeresp=..
    auto [xml3, client_hash] =
        moonlight::pair::get_client_hash(aes_key, server_secret, server_challenge_resp, server_pkey);
    // phase 4: GET /pair?clientpairingsecret=..
    auto client_cert = x509::cert_from_string(client_cert_str);
    if (!client_cert)
      return 0; // pair_phase4 answers "Unable to parse client certificate"
    auto client_sig = x509::get_cert_signature(client_cert);
    auto public_key = x509::get_cert_public_key(client_cert);
    auto xml4 = moonlight::pair::client_pair(aes_key, server_challenge, client_hash, client_pairing_secret,
                                             client_sig, public_key);
    (void)xml4.get<int>("root.paired");
  } catch (const std::exception &) {
    // The /pair endpoint catches std::runtime_error per phase and answers 400.
  }
  return 0;
}
