#ifndef RUNNER_SERVICE_CLIENT_H_
#define RUNNER_SERVICE_CLIENT_H_

#include <windows.h>

#include <nlohmann/json.hpp>

#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

struct HandleCloser {
  void operator()(HANDLE handle) const { ::CloseHandle(handle); }
};
using ScopedHandle = std::unique_ptr<void, HandleCloser>;

// Talks to the tunnel service over its named pipe. Calls return at once; a
// background thread does the I/O and connects when a call needs it.
class ServiceClient {
 public:
  struct Answer {
    // Empty if the call succeeded.
    std::string error_code;
    std::optional<std::string> error_details;
    nlohmann::json result;
  };
  using AnswerHandler = std::function<void(const Answer&)>;
  using StatusHandler = std::function<void(const nlohmann::json&)>;

  // |notify| runs on the background thread whenever Deliver() has work to do.
  ServiceClient(std::function<void()> notify, StatusHandler on_status);
  ~ServiceClient();

  ServiceClient(const ServiceClient&) = delete;
  ServiceClient& operator=(const ServiceClient&) = delete;

  void Call(const std::string& method, nlohmann::json params,
            AnswerHandler on_answer);

  // Runs the handlers of everything that arrived, on the calling thread.
  void Deliver();

 private:
  struct Request {
    uint64_t id;
    std::string line;
    AnswerHandler on_answer;
  };
  class Connection;

  void Run();
  void Post(std::function<void()> delivery);
  void Fail(const AnswerHandler& on_answer);
  bool HandleLine(Connection& connection, const std::string& line);

  const std::function<void()> notify_;
  const StatusHandler on_status_;
  const ScopedHandle stop_;
  const ScopedHandle requested_;
  uint64_t next_id_ = 1;

  std::mutex mutex_;
  std::vector<Request> requests_;
  std::vector<std::function<void()>> deliveries_;

  std::thread thread_;
};

#endif  // RUNNER_SERVICE_CLIENT_H_
