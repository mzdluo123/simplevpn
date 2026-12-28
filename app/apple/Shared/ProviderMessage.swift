import Foundation

enum TunnelID {
  static let provider = "com.rainchan.simplevpn.PacketTunnel"
  /// Darwin notification: the state changed or a probe finished. It carries no data; the app
  /// asks for it. Unlike app group files it also works between a user and a root process.
  static let changed = "com.rainchan.simplevpn.changed"
  static let powerSaving = "powerSaving"
  /// ID of the server to connect to. The system also starts the provider without the app.
  static let server = "server"
  /// Versions that knew only one server stored its profile under this name and no ID anywhere.
  static let singleServer = "profile"
}

/// An error of the core's vocabulary. `details` is what the interface expects for the code.
struct Failure: Error, Codable, Equatable {
  var code: String
  var details: String?

  static let internalError = Failure(code: "internal")
  static let notSignedIn = Failure(code: "not_signed_in")
}

/// Passed to the provider with `startVPNTunnel(options:)`. The system starts it without one.
enum StartRequest: Codable {
  case connect
  /// Signs in or out without setting up a tunnel. The session reports itself as connected once
  /// the result can be fetched with `taskResult`; the app then ends it.
  case login(LoginRequest)
  case logout(server: String)

  static let key = "request"

  func options() throws -> [String: NSObject] {
    [Self.key: try JSONEncoder().encode(self) as NSData]
  }

  init?(options: [String: NSObject]?) {
    guard let data = options?[Self.key] as? Data,
      let request = try? JSONDecoder().decode(Self.self, from: data)
    else { return nil }
    self = request
  }
}

struct LoginRequest: Codable {
  /// The core's form of a device.
  struct Device: Codable {
    var name: String
    var platform: String
    var replace: String?
  }

  /// ID under which the profile is stored.
  var server: String
  var bootstrap: String
  var username: String
  var password: String
  var device: Device
}

/// Messages to the running provider. Every reply is JSON except the log; an empty reply means
/// that there is nothing to report yet.
enum ProviderRequest: Codable {
  /// `CoreStatus`
  case status
  /// `TaskResult`
  case taskResult
  /// Plain text.
  case logs
  /// Answered at once, because a message must not stay open for the minutes a probe takes.
  case startProbe(maxSeconds: UInt16)
  /// What the core returned, once the probe finished.
  case probeResult
  case powerSaving(Bool)
  /// `TaskResult`. Also for a server that the tunnel does not lead to.
  case logout(server: String)
}

struct TaskResult: Codable {
  var failure: Failure?
}

/// What `tunnel_status` returns.
struct CoreStatus: Codable, Equatable {
  var state: String
  var errorCode: String?
  var username: String?
  var connectedAtMs: Int64
  var rxBytes: Int64
  var txBytes: Int64
}

struct CoreProbeResult: Codable, Equatable {
  var idleSeconds: Int64
  var alive: Bool
}

enum CoreReply {
  /// Splits the answer of `tunnel_login` into the profile and the error.
  static func login(_ json: String) -> Result<String, Failure> {
    guard let reply = try? JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any] else {
      return .failure(.internalError)
    }
    if let profile = reply["profile"] as? [String: Any], let text = text(of: profile) {
      return .success(text)
    }
    return .failure(failure(in: reply))
  }

  static func probe(_ json: Data) -> Result<[CoreProbeResult], Failure> {
    if let results = try? JSONDecoder().decode([CoreProbeResult].self, from: json) {
      return .success(results)
    }
    let reply = try? JSONSerialization.jsonObject(with: json) as? [String: Any]
    return .failure(failure(in: reply ?? [:]))
  }

  private static func failure(in reply: [String: Any]) -> Failure {
    guard let error = reply["error"] as? [String: Any], let code = error["code"] as? String else {
      return .internalError
    }
    let devices = (error["devices"] as? [Any]).flatMap(text(of:))
    let seconds = (error["retryAfter"] as? Int).map(String.init)
    return Failure(code: code, details: devices ?? seconds)
  }

  private static func text(of container: Any) -> String? {
    (try? JSONSerialization.data(withJSONObject: container)).map { String(decoding: $0, as: UTF8.self) }
  }
}
