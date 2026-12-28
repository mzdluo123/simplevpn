import Foundation
import Network
import NetworkExtension
import Tunnel

#if os(iOS)
  import UIKit
#endif

/// What the app keeps about a server. The profile stays with the provider, so `username` records
/// that there is one.
private struct Server: Codable {
  var id: String
  var name: String
  /// The core's JSON form.
  var bootstrap: String
  var username: String?
}

private struct Servers: Codable {
  /// ID of the server that the tunnel uses; nil only while there is none.
  var selected: String?
  var all: [Server] = []

  var current: Server? { all.first { $0.id == selected } }
}

/// Controls the tunnel from the app. There is one VPN configuration in the system settings, which
/// leads to the selected server.
@MainActor
final class TunnelManager {
  private enum Key {
    static let servers = "servers"
    static let singleBootstrap = "bootstrap"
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

  // MARK: Servers

  /// Read every time: while the device was not unlocked yet, iOS may start the app without access to
  /// its settings.
  private func servers() async throws -> Servers {
    if let data = defaults.data(forKey: Key.servers) { return try JSONDecoder().decode(Servers.self, from: data) }
    // Versions that knew only one server marked the sign-in in the VPN configuration alone.
    guard let bootstrap = defaults.string(forKey: Key.singleBootstrap) else { return Servers() }
    try await loadManager()
    let server = Server(
      id: TunnelID.singleServer, name: Self.defaultName(bootstrap), bootstrap: bootstrap,
      username: manager?.protocolConfiguration?.username)
    let servers = Servers(selected: server.id, all: [server])
    try store(servers)
    defaults.removeObject(forKey: Key.singleBootstrap)
    return servers
  }

  private func store(_ servers: Servers) throws {
    defaults.set(try JSONEncoder().encode(servers), forKey: Key.servers)
  }

  private func change(_ id: String, _ body: (inout Server) -> Void) async throws {
    var servers = try await servers()
    guard let index = servers.all.firstIndex(where: { $0.id == id }) else { throw Failure.internalError }
    body(&servers.all[index])
    try store(servers)
  }

  private static func defaultName(_ bootstrap: String) -> String {
    let json = try? JSONSerialization.jsonObject(with: Data(bootstrap.utf8)) as? [String: Any]
    let endpoints = json?["endpoints"] as? [[String: Any]]
    return endpoints?.first?["host"] as? String ?? ""
  }

  func serverList() async throws -> ServerList {
    let servers = try await servers()
    return ServerList(
      servers: servers.all.map { SavedServer(id: $0.id, name: $0.name, username: $0.username) },
      selected: servers.selected)
  }

  /// Returns the ID of the new server, or of the old one with the same configuration.
  func addServer(_ text: String) async throws -> String {
    guard let bootstrap = coreString(tunnel_parse_bootstrap(text)) else { throw Failure(code: "bad_bootstrap") }
    var servers = try await servers()
    if let old = servers.all.first(where: { $0.bootstrap == bootstrap }) { return old.id }
    #if os(iOS)
      // The keychain outlives the app, but after a new installation nothing refers to the old keys.
      if servers.all.isEmpty { try? ProfileStore.deleteAll() }
    #endif
    let server = Server(id: UUID().uuidString, name: Self.defaultName(bootstrap), bootstrap: bootstrap)
    servers.all.append(server)
    if servers.selected == nil { servers.selected = server.id }
    try store(servers)
    return server.id
  }

  func renameServer(_ id: String, name: String) async throws {
    try await change(id) { $0.name = name }
  }

  func selectServer(_ id: String) async throws {
    let saved = try await servers()
    guard saved.selected != id else { return }
    guard let server = saved.all.first(where: { $0.id == id }) else { throw Failure.internalError }
    try await loadManager()
    let wasOn = manager != nil && (!isIdle || manager?.isOnDemandEnabled == true)
    try await task {
      // Without a configuration there is nothing to update, and creating one asks the user.
      if manager != nil { try await save(server: id, username: server.username, onDemand: false) }
      var servers = try await servers()
      servers.selected = id
      try store(servers)
      await endSession()
    }
    if wasOn && server.username != nil { try await start() }
  }

  /// If the server was selected, the first of the others takes its place.
  func removeServer(_ id: String) async throws {
    guard let server = try await servers().all.first(where: { $0.id == id }) else { throw Failure.internalError }
    try await signOut(server)
    var servers = try await servers()
    servers.all.removeAll { $0.id == id }
    let wasSelected = servers.selected == id
    if wasSelected { servers.selected = servers.all.first?.id }
    try store(servers)
    // The user can also connect in the system settings.
    if wasSelected, manager != nil, let next = servers.current {
      try await save(server: next.id, username: next.username, onDemand: false)
    }
  }

  // MARK: Signing in and out

  func login(username: String, password: String, deviceName: String, replace: String?) async throws {
    guard let server = try await servers().current else { throw Failure(code: "bad_bootstrap") }
    guard await Self.hasNetwork() else { throw Failure(code: "no_network") }
    #if os(iOS)
      let platform = "ios"
    #else
      let platform = "macos"
    #endif
    let request = LoginRequest(
      server: server.id, bootstrap: server.bootstrap, username: username, password: password,
      device: .init(name: deviceName, platform: platform, replace: replace))
    try await task {
      try await prepareExtension()
      try await loadManager()
      try await save(server: server.id, username: nil, onDemand: false)
      await endSession()
      try await run(.login(request))
      try await change(server.id) { $0.username = username }
      try await save(server: server.id, username: username, onDemand: false)
    }
  }

  func logout() async throws {
    if let server = try await servers().current { try await signOut(server) }
  }

  /// Leaves a tunnel to another server alone.
  private func signOut(_ server: Server) async throws {
    guard server.username != nil, let current = try await servers().current else { return }
    let isCurrent = server.id == current.id
    try await task {
      defer {
        #if os(iOS)
          // Holds even if the system refused to start the provider.
          try? ProfileStore.delete(server: server.id)
        #endif
      }
      try await prepareExtension()
      try await loadManager()
      let onDemand = manager?.isOnDemandEnabled == true
      if isCurrent {
        // First, so that the system neither restarts the tunnel nor blocks traffic meanwhile.
        try await save(server: server.id, username: nil, onDemand: false)
      } else {
        // The provider can only be asked once the tunnel is up.
        while !isRunning && !isIdle { await waitForChange(since: changes) }
      }
      try await change(server.id) { $0.username = nil }
      if isRunning {
        let result = await request(.logout(server: server.id))
        if isCurrent { await endSession() }
        try Self.check(result)
      } else if isCurrent {
        await endSession()
        try await run(.logout(server: server.id))
      } else {
        try await save(server: current.id, username: nil, onDemand: false)
        var failure: Error?
        do {
          try await run(.logout(server: server.id))
        } catch {
          failure = error
        }
        try await save(server: current.id, username: current.username, onDemand: onDemand)
        if let failure { throw failure }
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
    guard let server = try await servers().current, let username = server.username else { throw Failure.notSignedIn }
    try await prepareExtension()
    try await loadManager()
    // With an on-demand rule the system connects whenever there is a network, also after a boot.
    try await save(server: server.id, username: username, onDemand: settings.startOnBoot)
    if !isRunning { try startSession(.connect) }
  }

  func stop() async throws {
    // Otherwise the system would connect again at once. The next start restores the rule.
    try await loadManager()
    if let server = try await servers().current, manager?.isOnDemandEnabled == true {
      try await save(server: server.id, username: server.username, onDemand: false)
    }
    await endSession()
  }

  func status() async throws -> TunnelStatus {
    func status(_ state: TunnelState, _ username: String?) -> TunnelStatus {
      TunnelStatus(state: state, username: username, connectedAtMs: 0, rxBytes: 0, txBytes: 0)
    }
    guard let server = try await servers().current, let username = server.username else {
      return status(.signedOut, nil)
    }
    try await loadManager()
    switch manager?.connection.status {
    case .connecting:
      return status(.connecting, username)
    case .connected, .reasserting:
      guard let reply = await request(.status), let core = try? JSONDecoder().decode(CoreStatus.self, from: reply)
      else { return status(isRunning ? .connecting : .disconnected, username) }
      if core.errorCode == Failure.notSignedIn.code {
        // The profile is gone, for example because the device was restored from a backup.
        try await change(server.id) { $0.username = nil }
        try await save(server: server.id, username: nil, onDemand: false)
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

  var settings: TunnelSettings {
    TunnelSettings(
      startOnBoot: defaults.bool(forKey: Key.startOnBoot),
      powerSaving: defaults.object(forKey: Key.powerSaving) as? Bool ?? true)
  }

  func updateSettings(_ settings: TunnelSettings) async throws {
    defaults.set(settings.startOnBoot, forKey: Key.startOnBoot)
    defaults.set(settings.powerSaving, forKey: Key.powerSaving)
    guard let server = try await servers().current, let username = server.username else { return }
    try await loadManager()
    // While disconnected, the rule would connect at once; the next start sets it.
    try await save(server: server.id, username: username, onDemand: settings.startOnBoot && !isIdle)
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

  /// Finds the configuration in the system settings, if there is one.
  private func loadManager() async throws {
    // The user may have deleted the configuration in the system settings.
    if manager?.connection.status == .invalid { manager = nil }
    if manager == nil { manager = try await NETunnelProviderManager.loadAllFromPreferences().first }
  }

  /// `username` is nil if nobody is signed in to the server, or for a session without a tunnel.
  private func save(server: String, username: String?, onDemand: Bool) async throws {
    let manager = manager ?? NETunnelProviderManager()
    let tunnel = manager.protocolConfiguration as? NETunnelProviderProtocol ?? NETunnelProviderProtocol()
    tunnel.providerBundleIdentifier = TunnelID.provider
    // Required, but only displayed in the system settings.
    tunnel.serverAddress = "SimpleVPN"
    tunnel.username = username
    tunnel.providerConfiguration = [TunnelID.powerSaving: settings.powerSaving, TunnelID.server: server]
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
      for server in try await servers().all { try await signOut(server) }
      try await loadManager()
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
