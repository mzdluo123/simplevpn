#ifndef RUNNER_TUNNEL_HOST_H_
#define RUNNER_TUNNEL_HOST_H_

#include <flutter/binary_messenger.h>
#include <windows.h>

#include <functional>
#include <optional>
#include <string>

#include "service_client.h"
#include "tunnel_api.g.h"

// Forwards the interface's calls to the tunnel service.
class ServiceTunnelHost : public simplevpn::TunnelHost {
 public:
  // Posts |message| to |window| when Deliver() has to be called.
  ServiceTunnelHost(flutter::BinaryMessenger* messenger, HWND window,
                    UINT message);
  ~ServiceTunnelHost() override;

  // Must be called on the platform thread, like everything else here.
  void Deliver() { client_.Deliver(); }

  // simplevpn::TunnelHost:
  void Servers(
      std::function<void(simplevpn::ErrorOr<simplevpn::ServerList> reply)>
          result) override;
  void AddServer(const std::string& uri,
                 std::function<void(simplevpn::ErrorOr<std::string> reply)>
                     result) override;
  void RenameServer(
      const std::string& id, const std::string& name,
      std::function<void(std::optional<simplevpn::FlutterError> reply)> result)
      override;
  void SelectServer(
      const std::string& id,
      std::function<void(std::optional<simplevpn::FlutterError> reply)> result)
      override;
  void RemoveServer(
      const std::string& id,
      std::function<void(std::optional<simplevpn::FlutterError> reply)> result)
      override;
  void Login(const std::string& username, const std::string& password,
             const std::string& device_name, const std::string* replace_device,
             std::function<void(std::optional<simplevpn::FlutterError> reply)>
                 result) override;
  void Logout(std::function<void(std::optional<simplevpn::FlutterError> reply)>
                  result) override;
  void Start(std::function<void(std::optional<simplevpn::FlutterError> reply)>
                 result) override;
  void Stop(std::function<void(std::optional<simplevpn::FlutterError> reply)>
                result) override;
  void Status(
      std::function<void(simplevpn::ErrorOr<simplevpn::TunnelStatus> reply)>
          result) override;
  void RunProbe(
      int64_t max_seconds,
      std::function<void(simplevpn::ErrorOr<flutter::EncodableList> reply)>
          result) override;
  void ExportLogs(std::function<void(simplevpn::ErrorOr<std::string> reply)>
                      result) override;
  void Settings(
      std::function<void(simplevpn::ErrorOr<simplevpn::TunnelSettings> reply)>
          result) override;
  void UpdateSettings(
      const simplevpn::TunnelSettings& settings,
      std::function<void(std::optional<simplevpn::FlutterError> reply)> result)
      override;
  void DeviceName(std::function<void(simplevpn::ErrorOr<std::string> reply)>
                      result) override;

 private:
  flutter::BinaryMessenger* const messenger_;
  simplevpn::TunnelEvents events_;
  ServiceClient client_;
};

#endif  // RUNNER_TUNNEL_HOST_H_
