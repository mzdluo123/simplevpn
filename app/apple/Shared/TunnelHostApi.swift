import Foundation

#if os(iOS)
  import Flutter
#else
  import FlutterMacOS
#endif

/// Translates between the Pigeon interface and `TunnelManager`.
final class TunnelHostApi: TunnelHost {
  private let manager: Task<TunnelManager, Never>

  init(messenger: FlutterBinaryMessenger) {
    let events = TunnelEvents(binaryMessenger: messenger)
    manager = Task { @MainActor in TunnelManager { status in events.onStatus(status: status) { _ in } } }
    TunnelHostSetup.setUp(binaryMessenger: messenger, api: self)
  }

  private func run<T>(
    _ completion: @escaping (Result<T, Error>) -> Void,
    _ body: @escaping @MainActor (TunnelManager) async throws -> T
  ) {
    let manager = manager
    Task { @MainActor in
      do {
        completion(.success(try await body(manager.value)))
      } catch {
        let failure = error as? Failure ?? .internalError
        completion(.failure(PigeonError(code: failure.code, message: nil, details: failure.details)))
      }
    }
  }

  func login(
    username: String, password: String, deviceName: String, replaceDevice: String?,
    completion: @escaping (Result<Void, Error>) -> Void
  ) {
    run(completion) {
      try await $0.login(username: username, password: password, deviceName: deviceName, replace: replaceDevice)
    }
  }

  func logout(completion: @escaping (Result<Void, Error>) -> Void) {
    run(completion) { try await $0.logout() }
  }

  func start(completion: @escaping (Result<Void, Error>) -> Void) {
    run(completion) { try await $0.start() }
  }

  func stop(completion: @escaping (Result<Void, Error>) -> Void) {
    run(completion) { try await $0.stop() }
  }

  func status(completion: @escaping (Result<TunnelStatus, Error>) -> Void) {
    run(completion) { try await $0.status() }
  }

  func servers(completion: @escaping (Result<ServerList, Error>) -> Void) {
    run(completion) { try await $0.serverList() }
  }

  func addServer(uri: String, completion: @escaping (Result<String, Error>) -> Void) {
    run(completion) { try await $0.addServer(uri) }
  }

  func renameServer(id: String, name: String?, completion: @escaping (Result<Void, Error>) -> Void) {
    run(completion) { try await $0.renameServer(id, name: name) }
  }

  func selectServer(id: String, completion: @escaping (Result<Void, Error>) -> Void) {
    run(completion) { try await $0.selectServer(id) }
  }

  func removeServer(id: String, completion: @escaping (Result<Void, Error>) -> Void) {
    run(completion) { try await $0.removeServer(id) }
  }

  func runProbe(maxSeconds: Int64, completion: @escaping (Result<[ProbeResult], Error>) -> Void) {
    run(completion) { try await $0.runProbe(maxSeconds: UInt16(clamping: maxSeconds)) }
  }

  func exportLogs(completion: @escaping (Result<String, Error>) -> Void) {
    run(completion) { await $0.exportLogs() }
  }

  func settings(completion: @escaping (Result<TunnelSettings, Error>) -> Void) {
    run(completion) { $0.settings }
  }

  func updateSettings(settings: TunnelSettings, completion: @escaping (Result<Void, Error>) -> Void) {
    run(completion) { try await $0.updateSettings(settings) }
  }

  func deviceName(completion: @escaping (Result<String, Error>) -> Void) {
    run(completion) { $0.deviceName }
  }

  #if os(macOS)
    /// Signs out, and removes the VPN configuration and the system extension.
    func uninstall(completion: @escaping (Result<Void, Error>) -> Void) {
      run(completion) { try await $0.uninstall() }
    }
  #endif
}
