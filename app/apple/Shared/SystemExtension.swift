import Foundation
import SystemExtensions
import os

/// Installs and removes the macOS system extension that contains the provider.
@MainActor
enum SystemExtension {
  private static var active = false

  /// Installs the extension, or replaces one from an older version of the app. Does nothing if
  /// this version is already installed.
  static func activate() async throws {
    guard !active else { return }
    try await submit(.activationRequest(forExtensionWithIdentifier: TunnelID.provider, queue: .main))
    active = true
  }

  static func deactivate() async throws {
    active = false
    try await submit(.deactivationRequest(forExtensionWithIdentifier: TunnelID.provider, queue: .main))
  }

  private static func submit(_ request: OSSystemExtensionRequest) async throws {
    try await withCheckedThrowingContinuation { continuation in
      let delegate = RequestDelegate(continuation)
      request.delegate = delegate
      OSSystemExtensionManager.shared.submitRequest(request)
    }
  }
}

private final class RequestDelegate: NSObject, OSSystemExtensionRequestDelegate {
  private let log = Logger(subsystem: "com.rainchan.simplevpn", category: "extension")
  private var continuation: CheckedContinuation<Void, Error>?
  /// Requests hold their delegate weakly.
  private var keepAlive: RequestDelegate?

  init(_ continuation: CheckedContinuation<Void, Error>) {
    self.continuation = continuation
    super.init()
    keepAlive = self
  }

  private func finish(_ result: Result<Void, Error>) {
    continuation?.resume(with: result)
    continuation = nil
  }

  func request(
    _ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
    withExtension ext: OSSystemExtensionProperties
  ) -> OSSystemExtensionRequest.ReplacementAction {
    .replace
  }

  /// The system tells the user where to approve, which may take any time. The user then tries
  /// again; the request stays pending until the approval.
  func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
    finish(.failure(Failure(code: "permission_denied")))
  }

  func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
    // Otherwise the extension only starts after a reboot.
    finish(result == .completed ? .success(()) : .failure(Failure(code: "service_unavailable")))
    keepAlive = nil
  }

  func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
    log.error("system extension request failed: \(error.localizedDescription, privacy: .public)")
    finish(.failure(Failure(code: "service_unavailable")))
    keepAlive = nil
  }
}
