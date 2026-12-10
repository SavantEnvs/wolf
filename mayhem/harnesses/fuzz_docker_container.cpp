// Fuzz the Docker Engine API reply decoder (src/core/src/platforms/all/docker/docker/json_formatters.hpp):
// DockerAPI::get_by_id() parses the daemon's JSON with utils::parse_json() and converts it with
// boost::json::value_to<docker::Container>(); the result is converted back with value_from(), as
// DockerAPI::create() does when it sends a container definition.
#include <boost/json.hpp>
#include <core/docker.hpp>
#include <cstddef>
#include <cstdint>
#include <docker/json_formatters.hpp>
#include <exception>
#include <helpers/logger.hpp>
#include <helpers/utils.hpp>
#include <string_view>

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  // utils::parse_json logs every malformed document at error level; keep the fuzzer output quiet.
  logs::init(logs::fatal);
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  auto json = utils::parse_json(std::string_view(reinterpret_cast<const char *>(data), size));
  try {
    auto container = boost::json::value_to<docker::Container>(json);
    boost::json::value back;
    boost::json::value_from(container.ports, back);
    for (const auto &m : container.mounts) {
      boost::json::value_from(m, back);
    }
    for (const auto &d : container.devices) {
      boost::json::value_from(d, back);
    }
  } catch (const std::exception &) {
    // boost::json's at()/as_*() throw on missing or mistyped fields by design; Wolf's callers catch it.
  }
  return 0;
}
