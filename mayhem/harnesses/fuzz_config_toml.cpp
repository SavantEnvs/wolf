// Fuzz Wolf's TOML config loader, state::load_or_default (src/moonlight-server/state/configTOML.cpp), the
// way wolf.cpp calls it at startup on WOLF_CFG_FILE: the input is the whole config.toml. It runs the
// rfl::toml/toml++ parse into BaseConfig, the config-version migration (it re-parses the file with
// toml::parse_file and rewrites it next to the source), then WolfConfig: paired clients, apps and
// profiles with their runner variants (AppCMD/AppDocker/child session) and the GStreamer encoder choice.
//
// Each input is written to a fresh directory under $TMPDIR (the loader writes a migrated copy and a
// backup beside it), loaded with a fresh event bus and session list, and the directory is removed
// afterwards. gst_init() runs once, as in wolf.cpp; the GStreamer registry is only read.
// wolf.cpp does not catch exceptions from load_or_default (a bad config stops the server at startup), so
// only std::exception is caught: anything else, and every sanitizer report, is a finding.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <gst/gst.h>
#include <helpers/logger.hpp>
#include <memory>
#include <state/config.hpp>
#include <string>

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv) {
  logs::init(logs::fatal);
  gst_init(argc, argv);
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  const char *tmp = std::getenv("TMPDIR");
  std::string dir = std::string(tmp && *tmp ? tmp : "/tmp") + "/wolf-config-XXXXXX";
  if (!mkdtemp(dir.data()))
    return 0;
  const std::string path = dir + "/config.toml";
  if (FILE *f = std::fopen(path.c_str(), "wb")) {
    std::fwrite(data, 1, size, f);
    std::fclose(f);
    try {
      auto event_bus = std::make_shared<wolf::core::events::EventBusType>();
      auto running_sessions = std::make_shared<immer::atom<immer::vector<wolf::core::events::StreamSession>>>();
      (void)state::load_or_default(path, event_bus, running_sessions);
    } catch (const std::exception &) {
    }
  }
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  return 0;
}
