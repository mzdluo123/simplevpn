import Foundation
import Network
import NetworkExtension
import Tunnel
import os

/// Connects the system's packet tunnel with the core, on iOS as an app extension and on macOS as
/// a system extension.
final class PacketTunnelProvider: NEPacketTunnelProvider {
  /// Guards all state. Shared by all instances: on macOS the process outlives a session, and the
  /// next one must wait until the core has stopped.
  private static let queue = DispatchQueue(label: "com.rainchan.simplevpn.provider", autoreleaseFrequency: .workItem)
  /// How long the app may take to fetch a result before the session ends by itself.
  private static let collectWithin: DispatchTimeInterval = .seconds(30)

  private let log = Logger(subsystem: TunnelID.provider, category: "provider")
  private let writeQueue = DispatchQueue(
    label: "com.rainchan.simplevpn.write", qos: .userInitiated, autoreleaseFrequency: .workItem)

  private var stopped = false
  private var monitor: NWPathMonitor?
  #if os(iOS)
    private var network = NetworkTracker(disconnectsAsleep: false)
  #else
    private var network = NetworkTracker(disconnectsAsleep: true)
  #endif
  private var power = PowerState()
  #if os(macOS)
    private var powerMonitor: PowerMonitor?
  #endif

  private var taskResult: TaskResult?
  private var startFailure: Failure?
  private var probing = false
  private var probeResult: String?

  // MARK: Session

  override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
    let request = StartRequest(options: options)
    Self.queue.async {
      switch request {
      case .login(let login):
        self.runTask(completionHandler) { self.signIn(login) }
      case .logout(let server):
        self.runTask(completionHandler) { self.signOut(server) }
      case .connect:
        self.connect { error in
          guard let failure = error as? Failure, failure == .notSignedIn else { return completionHandler(error) }
          // The app cannot see why a session failed to start, so it stays up to say so.
          self.startFailure = failure
          completionHandler(nil)
          self.endUnlessCollected()
        }
      case nil:
        self.connect(completionHandler)
      }
    }
  }

  override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
    Self.queue.async {
      self.stopped = true
      self.monitor?.cancel()
      self.monitor = nil
      #if os(macOS)
        self.powerMonitor = nil
      #endif
      TunnelCore.stop()
      completionHandler()
    }
  }

  private func connect(_ completion: @escaping (Error?) -> Void) {
    let configuration = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
    let server = configuration?[TunnelID.server] as? String ?? TunnelID.singleServer
    let profile: String
    do {
      guard let stored = try ProfileStore.load(server: server) else { return completion(Failure.notSignedIn) }
      profile = stored
    } catch {
      return completion(error)
    }
    power.saving = configuration?[TunnelID.powerSaving] as? Bool ?? true
    setTunnelNetworkSettings(Self.networkSettings()) { error in
      Self.queue.async {
        if let error { return completion(error) }
        guard !self.stopped else { return completion(Failure.internalError) }
        do {
          try self.startCore(profile, server: server)
        } catch {
          return completion(error)
        }
        #if os(macOS)
          self.watchPower()
        #endif
        // The device may have fallen asleep since.
        self.applyPowerSaving()
        self.watchNetwork()
        self.readPackets()
        completion(nil)
      }
    }
  }

  private static func networkSettings() -> NEPacketTunnelNetworkSettings {
    // Required, but only displayed: the core picks the server.
    let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
    let ipv4 = NEIPv4Settings(addresses: ["198.18.0.1"], subnetMasks: ["255.255.255.255"])
    ipv4.includedRoutes = [.default()]
    settings.ipv4Settings = ipv4
    // iOS ignores IPv6 prefixes longer than 120. Nothing else uses this one.
    let ipv6 = NEIPv6Settings(addresses: ["fc00::1"], networkPrefixLengths: [120])
    ipv6.includedRoutes = [.default()]
    settings.ipv6Settings = ipv6
    let dns = NEDNSSettings(servers: ["198.18.0.2"])
    // The empty domain matches every query.
    dns.matchDomains = [""]
    settings.dnsSettings = dns
    settings.mtu = NSNumber(value: TunnelCore.mtu)
    return settings
  }

  private func startCore(_ profile: String, server: String) throws {
    let flow = packetFlow
    try TunnelCore.start(
      profile: profile,
      writer: PacketWriter(queue: writeQueue) { packets, protocols in
        flow.writePackets(packets, withProtocols: protocols)
      },
      onStatus: { Self.notifyApp() },
      onProfile: { profile in
        Self.queue.async { self.replaceProfile(profile, server: server) }
      })
  }

  private func replaceProfile(_ profile: String, server: String) {
    do {
      try ProfileStore.save(profile, server: server)
    } catch {
      log.error("storing the profile failed: \((error as NSError).code)")
    }
  }

  private func readPackets() {
    packetFlow.readPackets { [weak self] packets, _ in
      autoreleasepool {
        for packet in packets {
          // The core copies the packet, so the bytes only have to last for the call.
          packet.withUnsafeBytes { bytes in
            tunnel_input(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
          }
        }
      }
      self?.readPackets()
    }
  }

  // MARK: Network and sleep

  private func watchNetwork() {
    let monitor = NWPathMonitor()
    monitor.pathUpdateHandler = { [weak self] path in
      self?.report { $0.update(NetworkState(path)) }
    }
    monitor.start(queue: Self.queue)
    self.monitor = monitor
  }

  private func report(_ change: (inout NetworkTracker) -> NetworkState?) {
    if let network = change(&network) { TunnelCore.setNetwork(network) }
  }

  override func sleep(completionHandler: @escaping () -> Void) {
    Self.queue.async {
      self.power.asleep = true
      self.applyPowerSaving()
      self.report { $0.sleep() }
      completionHandler()
    }
  }

  override func wake() {
    Self.queue.async {
      self.power.asleep = false
      self.report { $0.wake() }
      // Also drops connections that died during the sleep.
      self.applyPowerSaving()
    }
  }

  private func applyPowerSaving() {
    tunnel_set_interactive(power.isInteractive)
  }

  #if os(macOS)
    private func watchPower() {
      powerMonitor = PowerMonitor(queue: Self.queue) { [weak self] displayOff, onBattery in
        guard let self else { return }
        self.power.displayOff = displayOff
        self.power.onBattery = onBattery
        self.applyPowerSaving()
      }
    }
  #endif

  // MARK: Signing in and out

  /// Runs `work`, which blocks, and keeps the session up until the app has the result. The app
  /// ends the session, so signing in alone leaves the tunnel disconnected.
  private func runTask(_ completion: @escaping (Error?) -> Void, _ work: @escaping () -> TaskResult) {
    DispatchQueue.global(qos: .userInitiated).async {
      let result = work()
      Self.queue.async {
        guard !self.stopped else { return completion(Failure.internalError) }
        self.taskResult = result
        completion(nil)
        self.endUnlessCollected()
      }
    }
  }

  /// A session without a tunnel must not outlive an app that was closed meanwhile. This fires
  /// once, and never while a tunnel is running.
  private func endUnlessCollected() {
    Self.queue.asyncAfter(deadline: .now() + Self.collectWithin) { [weak self] in
      guard let self, !self.stopped else { return }
      self.cancelTunnelWithError(nil)
    }
  }

  private func signIn(_ request: LoginRequest) -> TaskResult {
    let reply = TunnelCore.login(request)
    return Self.queue.sync {
      // The user gave up; the app does not expect a profile any more.
      guard !stopped else { return TaskResult(failure: .internalError) }
      switch reply {
      case .success(let profile):
        do {
          try ProfileStore.save(profile, server: request.server)
          return TaskResult()
        } catch {
          log.error("storing the profile failed: \((error as NSError).code)")
          return TaskResult(failure: .internalError)
        }
      case .failure(let failure):
        return TaskResult(failure: failure)
      }
    }
  }

  private func signOut(_ server: String) -> TaskResult {
    if let profile = Self.queue.sync(execute: { try? ProfileStore.load(server: server) }) {
      TunnelCore.logout(profile: profile)
    }
    // On the queue, and so after any profile that the core still wanted to store.
    return Self.queue.sync {
      do {
        try ProfileStore.delete(server: server)
        return TaskResult()
      } catch {
        log.error("deleting the profile failed: \((error as NSError).code)")
        return TaskResult(failure: .internalError)
      }
    }
  }

  // MARK: Messages from the app

  override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
    let reply = completionHandler ?? { _ in }
    guard let request = try? JSONDecoder().decode(ProviderRequest.self, from: messageData) else { return reply(nil) }
    Self.queue.async { self.answer(request, reply) }
  }

  private func answer(_ request: ProviderRequest, _ reply: @escaping (Data?) -> Void) {
    let empty = Data()
    switch request {
    case .status:
      reply(coreString(tunnel_status()).map { Data($0.utf8) } ?? failedStatus() ?? empty)
    case .taskResult:
      reply(taskResult.flatMap { try? JSONEncoder().encode($0) } ?? empty)
    case .logs:
      reply(coreString(tunnel_log()).map { Data($0.utf8) } ?? empty)
    case .startProbe(let maxSeconds):
      startProbe(maxSeconds)
      reply(Data("{}".utf8))
    case .probeResult:
      reply(probeResult.map { Data($0.utf8) } ?? empty)
    case .powerSaving(let on):
      power.saving = on
      applyPowerSaving()
      reply(empty)
    case .logout(let server):
      DispatchQueue.global(qos: .userInitiated).async {
        reply(try? JSONEncoder().encode(self.signOut(server)))
      }
    }
  }

  private func failedStatus() -> Data? {
    guard let startFailure else { return nil }
    let status = CoreStatus(
      state: "failed", errorCode: startFailure.code, username: nil, connectedAtMs: 0, rxBytes: 0, txBytes: 0)
    return try? JSONEncoder().encode(status)
  }

  private func startProbe(_ maxSeconds: UInt16) {
    guard !probing else { return }
    probing = true
    probeResult = nil
    DispatchQueue.global(qos: .utility).async {
      let result = coreString(tunnel_probe(maxSeconds))
      Self.queue.async {
        self.probing = false
        self.probeResult = result
        Self.notifyApp()
      }
    }
  }

  private static func notifyApp() {
    CFNotificationCenterPostNotification(
      CFNotificationCenterGetDarwinNotifyCenter(), CFNotificationName(TunnelID.changed as CFString), nil, nil, true)
  }
}

extension NetworkState {
  /// `path` is the one for connections of this process, which stay outside of the tunnel. A utun
  /// interface may still be listed, but says nothing about the network below.
  fileprivate init(_ path: Network.NWPath) {
    guard path.status == .satisfied else {
      self = .offline
      return
    }
    let interface = path.availableInterfaces.first { !$0.name.hasPrefix("utun") }
    let type =
      switch interface?.type {
      case .wifi: TUNNEL_NETWORK_WIFI
      case .cellular: TUNNEL_NETWORK_CELLULAR
      default: TUNNEL_NETWORK_OTHER
      }
    self.init(available: true, type: type, interface: interface?.name)
  }
}
