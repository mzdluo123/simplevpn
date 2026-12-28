import Foundation
import Tunnel

/// The Rust core, which holds at most one tunnel per process.
final class TunnelCore {
  static let mtu = 8500

  /// The callbacks' context must stay valid until `tunnel_stop` returns.
  private static var running: TunnelCore?

  private let writer: PacketWriter
  private let onStatus: () -> Void
  private let onProfile: (String) -> Void

  private init(writer: PacketWriter, onStatus: @escaping () -> Void, onProfile: @escaping (String) -> Void) {
    self.writer = writer
    self.onStatus = onStatus
    self.onProfile = onProfile
  }

  /// The handlers run on the core's threads and must not block or call the core.
  static func start(
    profile: String, writer: PacketWriter, onStatus: @escaping () -> Void, onProfile: @escaping (String) -> Void
  ) throws {
    stop()
    let core = TunnelCore(writer: writer, onStatus: onStatus, onProfile: onProfile)
    running = core
    var callbacks = TunnelCallbacks(
      context: Unmanaged.passUnretained(core).toOpaque(),
      write_packet: { context, packet, length in
        guard let context, let packet else { return }
        Unmanaged<TunnelCore>.fromOpaque(context).takeUnretainedValue().writer.push(packet, length)
      },
      on_event: { context, kind, json in
        guard let context, let json else { return }
        let core = Unmanaged<TunnelCore>.fromOpaque(context).takeUnretainedValue()
        if kind == TUNNEL_EVENT_PROFILE {
          core.onProfile(String(cString: json))
        } else {
          core.onStatus()
        }
      },
      protect: nil)
    let result = tunnel_start(config(profile), &callbacks)
    if result != TUNNEL_OK {
      running = nil
      throw result == TUNNEL_NOT_SIGNED_IN ? Failure.notSignedIn : Failure.internalError
    }
  }

  static func stop() {
    tunnel_stop()
    running = nil
  }

  static func setNetwork(_ network: NetworkState) {
    tunnel_set_network(network.available, network.type)
  }

  /// Blocks.
  static func login(_ request: LoginRequest) -> Result<String, Failure> {
    guard let device = try? JSONEncoder().encode(request.device) else { return .failure(.internalError) }
    let reply = tunnel_login(
      request.bootstrap, request.username, request.password, String(decoding: device, as: UTF8.self), nil)
    guard let json = coreString(reply) else { return .failure(.internalError) }
    return CoreReply.login(json)
  }

  /// Asks the server of the profile to forget this device, and stops the tunnel if it leads there.
  /// Blocks for up to ten seconds. The device signs out whatever the server says.
  static func logout(profile: String) {
    _ = tunnel_logout(config(profile), nil)
  }

  private static func config(_ profile: String) -> String {
    let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.0.0"
    #if os(iOS)
      let lowMemory = true
    #else
      let lowMemory = false
    #endif
    return #"{"profile":\#(profile),"app_version":"\#(version)","mtu":\#(mtu),"low_memory":\#(lowMemory)}"#
  }
}
