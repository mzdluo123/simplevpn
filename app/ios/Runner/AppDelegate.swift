import Flutter
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate {
  private var tunnelHost: TunnelHostApi?

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    GeneratedPluginRegistrant.register(with: self)
    if let registrar = registrar(forPlugin: "TunnelHost") {
      tunnelHost = TunnelHostApi(messenger: registrar.messenger())
    }
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }
}
