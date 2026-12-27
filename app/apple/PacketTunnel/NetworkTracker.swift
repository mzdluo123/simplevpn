/// The network below the tunnel, as far as the core cares.
struct NetworkState: Equatable {
  var available: Bool
  /// One of `TUNNEL_NETWORK_*`.
  var type: Int32
  var interface: String?

  static let offline = NetworkState(available: false, type: 0, interface: nil)
}

/// Decides when to tell the core about the network. Every call closes all outer connections, so
/// it must only happen when the network is really another one.
struct NetworkTracker {
  /// A sleeping Mac keeps no connections; a locked iPhone does, for push messages.
  let disconnectsAsleep: Bool

  private var current: NetworkState?
  private var applied: NetworkState?
  private var asleep = false

  init(disconnectsAsleep: Bool) {
    self.disconnectsAsleep = disconnectsAsleep
  }

  /// Each of these returns the network to report, or nil if nothing changed.
  mutating func update(_ network: NetworkState) -> NetworkState? {
    current = network
    return change()
  }

  mutating func sleep() -> NetworkState? {
    asleep = true
    return change()
  }

  mutating func wake() -> NetworkState? {
    asleep = false
    return change()
  }

  private mutating func change() -> NetworkState? {
    let wanted = asleep && disconnectsAsleep ? .offline : current
    guard let wanted, wanted != applied else { return nil }
    applied = wanted
    return wanted
  }
}
