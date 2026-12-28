#include "tunnel_host.h"

#include <utility>

#include "utils.h"

using flutter::EncodableList;
using flutter::EncodableValue;
using nlohmann::json;
using simplevpn::ErrorOr;
using simplevpn::FlutterError;
using simplevpn::ProbeResult;
using simplevpn::SavedServer;
using simplevpn::ServerList;
using simplevpn::TunnelSettings;
using simplevpn::TunnelState;
using simplevpn::TunnelStatus;

namespace {

TunnelState ParseState(const std::string& name) {
  if (name == "signedOut") return TunnelState::kSignedOut;
  if (name == "disconnected") return TunnelState::kDisconnected;
  if (name == "connecting") return TunnelState::kConnecting;
  if (name == "connected") return TunnelState::kConnected;
  if (name == "waitingNetwork") return TunnelState::kWaitingNetwork;
  return TunnelState::kFailed;
}

TunnelStatus ParseStatus(const json& status) {
  TunnelStatus parsed(ParseState(status.value("state", "")),
                      status.value("connectedAtMs", int64_t{0}),
                      status.value("rxBytes", int64_t{0}),
                      status.value("txBytes", int64_t{0}));
  if (const auto code = status.find("errorCode");
      code != status.end() && code->is_string()) {
    parsed.set_error_code(code->get<std::string>());
  }
  if (const auto username = status.find("username");
      username != status.end() && username->is_string()) {
    parsed.set_username(username->get<std::string>());
  }
  return parsed;
}

ServerList ParseServers(const json& list) {
  EncodableList servers;
  for (const json& server : list.at("servers")) {
    SavedServer parsed(server.value("id", ""), server.value("address", ""));
    if (const auto name = server.find("name");
        name != server.end() && name->is_string()) {
      parsed.set_name(name->get<std::string>());
    }
    if (const auto username = server.find("username");
        username != server.end() && username->is_string()) {
      parsed.set_username(username->get<std::string>());
    }
    servers.push_back(flutter::CustomEncodableValue(parsed));
  }
  ServerList parsed(servers);
  if (const auto selected = list.find("selected");
      selected != list.end() && selected->is_string()) {
    parsed.set_selected(selected->get<std::string>());
  }
  return parsed;
}

FlutterError ToError(const ServiceClient::Answer& answer) {
  return FlutterError(answer.error_code, "",
                      answer.error_details
                          ? EncodableValue(*answer.error_details)
                          : EncodableValue());
}

// For calls without a result.
ServiceClient::AnswerHandler Finish(
    std::function<void(std::optional<FlutterError>)> result) {
  return [result = std::move(result)](const ServiceClient::Answer& answer) {
    if (answer.error_code.empty()) {
      result(std::nullopt);
    } else {
      result(ToError(answer));
    }
  };
}

// For calls whose result |parse| turns into a T.
template <typename T, typename Parse>
ServiceClient::AnswerHandler Finish(std::function<void(ErrorOr<T>)> result,
                                    Parse parse) {
  return [result = std::move(result),
          parse](const ServiceClient::Answer& answer) {
    if (answer.error_code.empty()) {
      result(ErrorOr<T>(parse(answer.result)));
    } else {
      result(ErrorOr<T>(ToError(answer)));
    }
  };
}

}  // namespace

ServiceTunnelHost::ServiceTunnelHost(flutter::BinaryMessenger* messenger,
                                     HWND window, UINT message)
    : messenger_(messenger),
      events_(messenger),
      client_(
          [window, message] { ::PostMessageW(window, message, 0, 0); },
          [this](const json& status) {
            events_.OnStatus(
                ParseStatus(status), [] {}, [](const FlutterError&) {});
          }) {
  simplevpn::TunnelHost::SetUp(messenger_, this);
}

ServiceTunnelHost::~ServiceTunnelHost() {
  simplevpn::TunnelHost::SetUp(messenger_, nullptr);
}

void ServiceTunnelHost::Servers(
    std::function<void(ErrorOr<ServerList> reply)> result) {
  client_.Call("servers", nullptr, Finish(std::move(result), ParseServers));
}

void ServiceTunnelHost::AddServer(
    const std::string& uri,
    std::function<void(ErrorOr<std::string> reply)> result) {
  client_.Call("addServer", {{"uri", uri}},
               Finish(std::move(result), [](const json& answer) {
                 return answer.get<std::string>();
               }));
}

void ServiceTunnelHost::RenameServer(
    const std::string& id, const std::string* name,
    std::function<void(std::optional<FlutterError> reply)> result) {
  json params = {{"id", id}, {"name", nullptr}};
  if (name) {
    params["name"] = *name;
  }
  client_.Call("renameServer", std::move(params), Finish(std::move(result)));
}

void ServiceTunnelHost::SelectServer(
    const std::string& id,
    std::function<void(std::optional<FlutterError> reply)> result) {
  client_.Call("selectServer", {{"id", id}}, Finish(std::move(result)));
}

void ServiceTunnelHost::RemoveServer(
    const std::string& id,
    std::function<void(std::optional<FlutterError> reply)> result) {
  client_.Call("removeServer", {{"id", id}}, Finish(std::move(result)));
}

void ServiceTunnelHost::Login(
    const std::string& username, const std::string& password,
    const std::string& device_name, const std::string* replace_device,
    std::function<void(std::optional<FlutterError> reply)> result) {
  json params = {{"username", username},
                 {"password", password},
                 {"deviceName", device_name},
                 {"replaceDevice", nullptr}};
  if (replace_device) {
    params["replaceDevice"] = *replace_device;
  }
  client_.Call("login", std::move(params), Finish(std::move(result)));
}

void ServiceTunnelHost::Logout(
    std::function<void(std::optional<FlutterError> reply)> result) {
  client_.Call("logout", nullptr, Finish(std::move(result)));
}

void ServiceTunnelHost::Start(
    std::function<void(std::optional<FlutterError> reply)> result) {
  client_.Call("start", nullptr, Finish(std::move(result)));
}

void ServiceTunnelHost::Stop(
    std::function<void(std::optional<FlutterError> reply)> result) {
  client_.Call("stop", nullptr, Finish(std::move(result)));
}

void ServiceTunnelHost::Status(
    std::function<void(ErrorOr<TunnelStatus> reply)> result) {
  client_.Call("status", nullptr, Finish(std::move(result), ParseStatus));
}

void ServiceTunnelHost::RunProbe(
    int64_t max_seconds,
    std::function<void(ErrorOr<EncodableList> reply)> result) {
  client_.Call(
      "runProbe", {{"maxSeconds", max_seconds}},
      Finish(std::move(result), [](const json& answer) {
        EncodableList results;
        for (const json& probe : answer) {
          results.push_back(flutter::CustomEncodableValue(
              ProbeResult(probe.value("idleSeconds", int64_t{0}),
                          probe.value("alive", false))));
        }
        return results;
      }));
}

void ServiceTunnelHost::ExportLogs(
    std::function<void(ErrorOr<std::string> reply)> result) {
  client_.Call("exportLogs", nullptr,
               Finish(std::move(result), [](const json& answer) {
                 return answer.get<std::string>();
               }));
}

void ServiceTunnelHost::Settings(
    std::function<void(ErrorOr<TunnelSettings> reply)> result) {
  client_.Call("settings", nullptr,
               Finish(std::move(result), [](const json& answer) {
                 return TunnelSettings(answer.value("startOnBoot", false),
                                       answer.value("powerSaving", true));
               }));
}

void ServiceTunnelHost::UpdateSettings(
    const TunnelSettings& settings,
    std::function<void(std::optional<FlutterError> reply)> result) {
  client_.Call("updateSettings",
               {{"startOnBoot", settings.start_on_boot()},
                {"powerSaving", settings.power_saving()}},
               Finish(std::move(result)));
}

void ServiceTunnelHost::DeviceName(
    std::function<void(ErrorOr<std::string> reply)> result) {
  wchar_t name[256];
  DWORD size = ARRAYSIZE(name);
  if (::GetComputerNameExW(ComputerNameDnsHostname, name, &size)) {
    result(Utf8FromUtf16(name));
  } else {
    result(FlutterError("internal"));
  }
}
