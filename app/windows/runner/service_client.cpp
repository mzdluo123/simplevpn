#include "service_client.h"

#include <aclapi.h>

#include <deque>
#include <map>
#include <utility>

namespace {

constexpr wchar_t kPipeName[] = L"\\\\.\\pipe\\simplevpn";
constexpr DWORD kBusyTimeoutMs = 2000;
constexpr DWORD kReadSize = 4096;
// Exported logs are the longest answers.
constexpr size_t kMaxLine = 1 << 20;

ScopedHandle NewEvent(bool manual_reset) {
  return ScopedHandle(::CreateEventW(nullptr, manual_reset, FALSE, nullptr));
}

// Another program could have taken the name while the service was not running,
// and the next message may contain a password.
bool BelongsToSystem(HANDLE pipe) {
  PSID owner = nullptr;
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (::GetSecurityInfo(pipe, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION,
                        &owner, nullptr, nullptr, nullptr,
                        &descriptor) != ERROR_SUCCESS) {
    return false;
  }
  const bool trusted = ::IsWellKnownSid(owner, WinLocalSystemSid);
  ::LocalFree(descriptor);
  return trusted;
}

ScopedHandle OpenPipe() {
  for (int attempt = 0; attempt < 2; ++attempt) {
    // GENERIC_WRITE would include the right to create instances of the pipe,
    // which the service does not grant.
    HANDLE pipe = ::CreateFileW(
        kPipeName, GENERIC_READ | FILE_WRITE_DATA, 0, nullptr, OPEN_EXISTING,
        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
        nullptr);
    if (pipe != INVALID_HANDLE_VALUE) {
      ScopedHandle scoped(pipe);
      return BelongsToSystem(pipe) ? std::move(scoped) : nullptr;
    }
    if (::GetLastError() != ERROR_PIPE_BUSY ||
        !::WaitNamedPipeW(kPipeName, kBusyTimeoutMs)) {
      break;
    }
  }
  return nullptr;
}

}  // namespace

// One open pipe with at most one read and one write in progress.
class ServiceClient::Connection {
 public:
  explicit Connection(ScopedHandle pipe)
      : pipe_(std::move(pipe)),
        read_event_(NewEvent(true)),
        write_event_(NewEvent(true)) {
    read_.hEvent = read_event_.get();
    write_.hEvent = write_event_.get();
  }

  ~Connection() {
    // The buffers must stay until the system is done with them.
    ::CancelIoEx(pipe_.get(), nullptr);
    DWORD size;
    if (reading_) {
      ::GetOverlappedResult(pipe_.get(), &read_, &size, TRUE);
    }
    if (writing_) {
      ::GetOverlappedResult(pipe_.get(), &write_, &size, TRUE);
    }
    for (std::string& line : outgoing_) {
      Wipe(line);
    }
  }

  HANDLE read_event() const { return read_event_.get(); }
  HANDLE write_event() const { return write_event_.get(); }
  bool writing() const { return writing_; }

  bool StartRead() {
    reading_ = Started(
        ::ReadFile(pipe_.get(), chunk_, kReadSize, nullptr, &read_));
    return reading_;
  }

  // Appends what was read to |received| and continues reading.
  bool FinishRead() {
    DWORD size = 0;
    reading_ = false;
    if (!::GetOverlappedResult(pipe_.get(), &read_, &size, FALSE)) {
      return false;
    }
    received.append(chunk_, size);
    return StartRead();
  }

  bool Write(std::string line) {
    outgoing_.push_back(std::move(line));
    return writing_ || StartWrite();
  }

  bool FinishWrite() {
    DWORD size = 0;
    writing_ = false;
    // The pipe is in byte mode, but an overlapped write completes as a whole.
    if (!::GetOverlappedResult(pipe_.get(), &write_, &size, FALSE)) {
      return false;
    }
    Wipe(outgoing_.front());
    outgoing_.pop_front();
    return outgoing_.empty() || StartWrite();
  }

  std::string received;
  std::map<uint64_t, AnswerHandler> pending;

 private:
  static bool Started(BOOL result) {
    return result || ::GetLastError() == ERROR_IO_PENDING;
  }

  // Lines can contain a password.
  static void Wipe(std::string& line) {
    ::SecureZeroMemory(line.data(), line.size());
  }

  bool StartWrite() {
    const std::string& line = outgoing_.front();
    writing_ = Started(::WriteFile(pipe_.get(), line.data(),
                                   static_cast<DWORD>(line.size()), nullptr,
                                   &write_));
    return writing_;
  }

  const ScopedHandle pipe_;
  const ScopedHandle read_event_;
  const ScopedHandle write_event_;
  OVERLAPPED read_{};
  OVERLAPPED write_{};
  bool reading_ = false;
  bool writing_ = false;
  char chunk_[kReadSize];
  std::deque<std::string> outgoing_;
};

ServiceClient::ServiceClient(std::function<void()> notify,
                             StatusHandler on_status)
    : notify_(std::move(notify)),
      on_status_(std::move(on_status)),
      stop_(NewEvent(true)),
      requested_(NewEvent(false)),
      thread_([this] { Run(); }) {}

ServiceClient::~ServiceClient() {
  ::SetEvent(stop_.get());
  thread_.join();
}

void ServiceClient::Call(const std::string& method, nlohmann::json params,
                         AnswerHandler on_answer) {
  const uint64_t id = next_id_++;
  nlohmann::json request = {
      {"id", id}, {"method", method}, {"params", std::move(params)}};
  std::string line = request.dump() + "\n";
  {
    std::lock_guard<std::mutex> lock(mutex_);
    requests_.push_back({id, std::move(line), std::move(on_answer)});
  }
  ::SetEvent(requested_.get());
}

void ServiceClient::Deliver() {
  std::vector<std::function<void()>> deliveries;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    deliveries.swap(deliveries_);
  }
  for (const auto& delivery : deliveries) {
    delivery();
  }
}

void ServiceClient::Post(std::function<void()> delivery) {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    deliveries_.push_back(std::move(delivery));
  }
  notify_();
}

void ServiceClient::Fail(const AnswerHandler& on_answer) {
  Post([on_answer] { on_answer({"service_unavailable", std::nullopt, {}}); });
}

void ServiceClient::Run() {
  std::unique_ptr<Connection> connection;
  for (;;) {
    HANDLE handles[4] = {stop_.get(), requested_.get()};
    DWORD count = 2;
    if (connection) {
      handles[count++] = connection->read_event();
      if (connection->writing()) {
        handles[count++] = connection->write_event();
      }
    }
    bool healthy = false;
    switch (::WaitForMultipleObjects(count, handles, FALSE, INFINITE)) {
      case WAIT_OBJECT_0 + 1: {
        std::vector<Request> requests;
        {
          std::lock_guard<std::mutex> lock(mutex_);
          requests.swap(requests_);
        }
        if (!connection) {
          if (ScopedHandle pipe = OpenPipe()) {
            connection = std::make_unique<Connection>(std::move(pipe));
            healthy = connection->StartRead();
          }
        } else {
          healthy = true;
        }
        for (Request& request : requests) {
          if (!healthy) {
            Fail(request.on_answer);
            continue;
          }
          connection->pending.emplace(request.id, std::move(request.on_answer));
          healthy = connection->Write(std::move(request.line));
        }
        break;
      }
      case WAIT_OBJECT_0 + 2: {
        healthy = connection->FinishRead();
        std::string& received = connection->received;
        size_t start = 0;
        for (size_t end; (end = received.find('\n', start)) != std::string::npos;
             start = end + 1) {
          healthy &= HandleLine(*connection, received.substr(start, end - start));
        }
        received.erase(0, start);
        healthy &= received.size() <= kMaxLine;
        break;
      }
      case WAIT_OBJECT_0 + 3:
        healthy = connection->FinishWrite();
        break;
      default:
        return;
    }
    if (!healthy && connection) {
      // The next call connects again.
      for (const auto& [id, on_answer] : connection->pending) {
        Fail(on_answer);
      }
      connection.reset();
    }
  }
}

bool ServiceClient::HandleLine(Connection& connection,
                               const std::string& line) {
  nlohmann::json message = nlohmann::json::parse(line, nullptr, false);
  if (!message.is_object()) {
    return false;
  }
  if (message.contains("event")) {
    if (message["event"] == "status") {
      Post([this, status = std::move(message["status"])] {
        on_status_(status);
      });
    }
    return true;
  }
  const auto pending = connection.pending.find(message.value("id", uint64_t{0}));
  if (pending == connection.pending.end()) {
    return false;
  }
  Answer answer;
  if (const auto error = message.find("error"); error != message.end()) {
    answer.error_code = error->value("code", "internal");
    if (const auto details = error->find("details"); details != error->end()) {
      answer.error_details = details->get<std::string>();
    }
  } else {
    answer.result = std::move(message["result"]);
  }
  Post([on_answer = std::move(pending->second), answer = std::move(answer)] {
    on_answer(answer);
  });
  connection.pending.erase(pending);
  return true;
}
