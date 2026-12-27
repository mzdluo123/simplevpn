import Foundation
import Network
import NetworkExtension
import Tunnel

#if os(iOS)
  import UIKit
#endif

/// Controls the tunnel from the app. The VPN configuration in the system settings is the record
/// of who is signed in; the profile stays with the provider.
@MainActor
final class TunnelManager {
  private enum Key {
    static let bootstrap = "bootstrap"
    static let startOnBoot = "startOnBoot"
    static let powerSaving = "powerSaving"
  }

  private let defaults = UserDefaults.standard
  private let onStatus: (TunnelStatus) -> Void

  private var manager: NETunnelProviderManager?
  private var reported: TunnelStatus?
  /// Set while signing in or out, whose sessions are not the user's tunnel.
  private var inTask = false
  /// Whether the session has left the idle state since the last start.
  private var started = false
  /// The provider can only be asked while it runs, so its last log is kept.
  private var lastLogs = ""

  /// Counts system notifications, so that none is missed between a check and the wait for it.
  private var changes = 0
  private var waiting: [CheckedContinuation<Void, Never>] = []
  private var replies: [UUID: CheckedContinuation<Data?, Never>] = [:]

  init(onStatus: @escaping (TunnelStatus) -> Void) {
    self.onStatus = onStatus
    // One instance lives as long as the process, so nothing is ever unregistered.
    var names: [Notification.Name] = [.NEVPNStatusDidChange]
    #if os(iOS)
      names.append(UIApplication.didBecomeActiveNotification)
    #endif
    for name in names {
      _ = NotificationCenter.default.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
        // Synchronously, or a session that fails at once would go unnoticed.
        MainActor.assumeIsolated { self?.noteChange() }
      }
    }
    CFNotificationCenterAddObserver(
      CFNotificationCenterGetDarwinNotifyCenter(), Unmanaged.passUnretained(self).toOpaque(),
      { _, observer, _, _, _ in
        guard let observer else { return }
        let manager = Unmanaged<TunnelManager>.fromOpaque(observer).takeUnretainedValue()
        // Delivered on the run loop that registered, the main one.
        MainActor.assumeIsolated { manager.noteChange() }
      }, TunnelID.changed as CFString, nil, .deliverImmediately)
  }

  // MARK: Signing in and out

  func login(username: String, password: String, deviceName: String, replace: String?) async throws {
    guard let bootstrap = defaults.string(forKey: Key.bootstrap) else { throw Failure(code: "bad_bootstrap") }
    guard await Self.hasNetwork() else { throw Failure(code: "no_network") }
    #if os(iOS)
      let platform = "ios"
    #else
      let platform = "macos"
    #endif
    let request = LoginRequest(
      bootstrap: bootstrap, username: username, password: password,
      device: .init(name: deviceName, platform: platform, replace: replace))
    try await task {
      try await prepareExtension()
      try await save(username: nil, onDemand: false)
      await endSession()
      try await run(.login(request))
      try await save(username: username, onDemand: false)
    }
  }

  func logout() async throws {
    guard try await username() != nil else { return }
    try await task {
      defer {
        #if os(iOS)
          // Holds even if the system refused to start the provider.
          try? ProfileStore.delete()
        #endif
      }
      try await prepareExtension()
      // First, so that the system neither restarts the tunnel nor blocks traffic meanwhile.
      try await save(username: nil, onDemand: false)
      if isRunning {
        let result = await request(.logout)
        await endSession()
        try Self.check(result)
      } else {
        await endSession()
        try await run(.logout)
      }
    }
  }

  private func task(_ body: () async throws -> Void) async throws {
    guard !inTask else { throw Failure.internalError }
    inTask = true
    defer {
      inTask = false
      Task { await report() }
    }
    try await body()
  }

  /// Runs a session that signs in or out. Afterwards the VPN is disconnected again.
  private func run(_ start: StartRequest) async throws {
    try startSession(start)
    // Until then, the status is still the one from before the start.
    while !started { await waitForChange(since: changes) }
    while !isRunning && !isIdle { await waitForChange(since: changes) }
    let result = await request(.taskResult)
    await endSession()
    try Self.check(result)
  }

  private static func check(_ reply: Data?) throws {
    guard let reply, let result = try? JSONDecoder().decode(TaskResult.self, from: reply) else {
      throw Failure.internalError
    }
    if let failure = result.failure { throw failure }
  }

  /// The core cannot tell a missing network from an unreachable server while signing in.
  private static func hasNetwork() async -> Bool {
    let monitor = NWPathMonitor()
    defer { monitor.cancel() }
    return await withCheckedContinuation { continuation in
      var answered = false
      monitor.pathUpdateHandler = { path in
        guard !answered else { return }
        answered = true
        continuation.resume(returning: path.status != .unsatisfied)
      }
      monitor.start(queue: DispatchQueue(label: "com.rainchan.simplevpn.path"))
    }
  }

  // MARK: Tunnel

  func start() async throws {
    guard let username = try await username() else { throw Failure.notSignedIn }
    try await prepareExtension()
    // With an on-demand rule the system connects whenever there is a network, also after a boot.
    try await save(username: username, onDemand: settings.startOnBoot)
    if !isRunning { try startSession(.connect) }
  }

  func stop() async throws {
    // Otherwise the system would connect again at once. The next start restores the rule.
    if let username = try await username(), manager?.isOnDemandEnabled == true {
      try await save(username: username, onDemand: false)
    }
    await endSession()
  }

  func status() async throws -> TunnelStatus {
    func status(_ state: TunnelState, _ username: String?) -> TunnelStatus {
      TunnelStatus(state: state, username: username, connectedAtMs: 0, rxBytes: 0, txBytes: 0)
    }
    guard let username = try await username() else { return status(.signedOut, nil) }
    switch manager?.connection.status {
    case .connecting:
      return status(.connecting, username)
    case .connected, .reasserting:
      guard let reply = await request(.status), let core = try? JSONDecoder().decode(CoreStatus.self, from: reply)
      else { return status(isRunning ? .connecting : .disconnected, username) }
      if core.errorCode == Failure.notSignedIn.code {
        // The profile is gone, for example because the device was restored from a backup.
        try await save(username: nil, onDemand: false)
        await endSession()
        return status(.signedOut, nil)
      }
      return TunnelStatus(core)
    default:
      return status(.disconnected, username)
    }
  }

  func runProbe(maxSeconds: UInt16) async throws -> [ProbeResult] {
    guard await request(.startProbe(maxSeconds: maxSeconds)) != nil else { throw Failure(code: "unreachable") }
    while true {
      let seen = changes
      if let reply = await request(.probeResult) {
        return try CoreReply.probe(reply).get().map { ProbeResult(idleSeconds: $0.idleSeconds, alive: $0.alive) }
      }
      guard isRunning else { throw Failure(code: "unreachable") }
      await waitForChange(since: seen)
    }
  }

  func exportLogs() async -> String {
    if let logs = await request(.logs) { lastLogs = String(decoding: logs, as: UTF8.self) }
    return lastLogs
  }

  // MARK: Settings

  var hasBootstrap: Bool { defaults.string(forKey: Key.bootstrap) != nil }

  func importBootstrap(_ text: String) throws {
    guard let json = coreString(tunnel_parse_bootstrap(text)) else { throw Failure(code: "bad_bootstrap") }
    defaults.set(json, forKey: Key.bootstrap)
  }

  var settings: TunnelSettings {
    TunnelSettings(
      startOnBoot: defaults.bool(forKey: Key.startOnBoot),
      powerSaving: defaults.object(forKey: Key.powerSaving) as? Bool ?? true)
  }

  func updateSettings(_ settings: TunnelSettings) async throws {
    defaults.set(settings.startOnBoot, forKey: Key.startOnBoot)
    defaults.set(settings.powerSaving, forKey: Key.powerSaving)
    guard let username = try await username() else { return }
    // While disconnected, the rule would connect at once; the next start sets it.
    try await save(username: username, onDemand: settings.startOnBoot && !isIdle)
    _ = await request(.powerSaving(settings.powerSaving))
  }

  var deviceName: String {
    #if os(iOS)
      UIDevice.current.name
    #else
      Host.current().localizedName ?? "Mac"
    #endif
  }

  // MARK: VPN configuration

  /// Who is signed in, if anyone.
  private func username() async throws -> String? {
    // The user may have deleted the configuration in the system settings.
    if manager?.connection.status == .invalid { manager = nil }
    if manager == nil { manager = try await NETunnelProviderManager.loadAllFromPreferences().first }
    return manager?.protocolConfiguration?.username
  }

  private func save(username: String?, onDemand: Bool) async throws {
    let manager = manager ?? NETunnelProviderManager()
    let tunnel = manager.protocolConfiguration as? NETunnelProviderProtocol ?? NETunnelProviderProtocol()
    tunnel.providerBundleIdentifier = TunnelID.provider
    // Required, but only displayed in the system settings.
    tunnel.serverAddress = "SimpleVPN"
    tunnel.username = username
    tunnel.providerConfiguration = [TunnelID.powerSaving: settings.powerSaving]
    // Sessions that only sign in or out have no routes and must not block the other traffic.
    tunnel.includeAllNetworks = username != nil
    tunnel.excludeLocalNetworks = false
    if #available(iOS 16.4, macOS 13.3, *) { tunnel.excludeAPNs = false }
    manager.protocolConfiguration = tunnel
    manager.localizedDescription = "SimpleVPN"
    manager.isEnabled = true
    manager.onDemandRules = [NEOnDemandRuleConnect()]
    manager.isOnDemandEnabled = onDemand
    do {
      try await manager.saveToPreferences()
      // A new configuration can only be started after it was loaded again.
      try await manager.loadFromPreferences()
    } catch {
      // The next attempt must not build on settings that the system did not accept.
      self.manager = nil
      throw Failure(code: "permission_denied")
    }
    self.manager = manager
  }

  private func prepareExtension() async throws {
    #if os(macOS)
      try await SystemExtension.activate()
    #endif
  }

  #if os(macOS)
    func uninstall() async throws {
      try await logout()
      await endSession()
      try await manager?.removeFromPreferences()
      manager = nil
      try await SystemExtension.deactivate()
    }
  #endif

  // MARK: Session

  private var isRunning: Bool {
    guard let status = manager?.connection.status else { return false }
    return status == .connected || status == .reasserting
  }

  private var isIdle: Bool {
    let status = manager?.connection.status ?? .invalid
    return status == .disconnected || status == .invalid
  }

  private func startSession(_ request: StartRequest) throws {
    started = false
    try manager?.connection.startVPNTunnel(options: request.options())
  }

  private func endSession() async {
    guard let connection = manager?.connection, !isIdle else { return }
    _ = await exportLogs()
    connection.stopVPNTunnel()
    while !isIdle { await waitForChange(since: changes) }
  }

  /// Nil if the provider has nothing to say or does not run.
  private func request(_ request: ProviderRequest) async -> Data? {
    guard isRunning, let session = manager?.connection as? NETunnelProviderSession,
      let message = try? JSONEncoder().encode(request)
    else { return nil }
    let id = UUID()
    let reply: Data? = await withCheckedContinuation { continuation in
      replies[id] = continuation
      do {
        try session.sendProviderMessage(message) { reply in
          Task { @MainActor in self.replies.removeValue(forKey: id)?.resume(returning: reply) }
        }
      } catch {
        replies.removeValue(forKey: id)?.resume(returning: nil)
      }
    }
    return reply?.isEmpty == false ? reply : nil
  }

  private func noteChange() {
    changes += 1
    if !isIdle { started = true }
    let waiting = waiting
    self.waiting = []
    waiting.forEach { $0.resume() }
    if !isRunning {
      // The provider is gone and will not answer.
      let replies = replies
      self.replies = [:]
      replies.values.forEach { $0.resume(returning: nil) }
    }
    Task { await report() }
  }

  private func waitForChange(since seen: Int) async {
    guard changes == seen else { return }
    await withCheckedContinuation { waiting.append($0) }
  }

  /// Tells the interface about a new state, but not about traffic.
  private func report() async {
    guard !inTask, let status = try? await status(), !inTask else { return }
    let isNew =
      reported.map {
        $0.state != status.state || $0.errorCode != status.errorCode || $0.username != status.username
      } ?? true
    if isNew {
      reported = status
      onStatus(status)
    }
  }
}

extension TunnelStatus {
  fileprivate init(_ core: CoreStatus) {
    let state: TunnelState =
      switch core.state {
      case "signedOut": .signedOut
      case "disconnected": .disconnected
      case "connecting": .connecting
      case "connected": .connected
      case "waitingNetwork": .waitingNetwork
      default: .failed
      }
    self.init(
      state: state, errorCode: core.errorCode, username: core.username, connectedAtMs: core.connectedAtMs,
      rxBytes: core.rxBytes, txBytes: core.txBytes)
  }
}
