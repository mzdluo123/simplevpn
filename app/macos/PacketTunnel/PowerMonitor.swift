import Foundation
import IOKit.ps

/// Watches the display and the power source through system notifications, without polling.
final class PowerMonitor {
  /// Its state is 0 while the display is off. Not part of the public headers.
  private static let displayStatus = "com.apple.iokit.hid.displayStatus"

  private let onChange: (_ displayOff: Bool, _ onBattery: Bool) -> Void
  private var display: Int32?
  private var source: Int32?

  /// Reports the current state from `init` and every change on `queue`.
  init(queue: DispatchQueue, onChange: @escaping (_ displayOff: Bool, _ onBattery: Bool) -> Void) {
    self.onChange = onChange
    display = register(Self.displayStatus, queue)
    source = register(kIOPSNotifyPowerSource, queue)
    report()
  }

  deinit {
    for token in [display, source] {
      if let token { notify_cancel(token) }
    }
  }

  private func register(_ name: String, _ queue: DispatchQueue) -> Int32? {
    var token: Int32 = 0
    let status = notify_register_dispatch(name, &token, queue) { [weak self] _ in self?.report() }
    return status == UInt32(NOTIFY_STATUS_OK) ? token : nil
  }

  private func report() {
    onChange(isDisplayOff, isOnBattery)
  }

  private var isDisplayOff: Bool {
    var state: UInt64 = 0
    guard let display, notify_get_state(display, &state) == UInt32(NOTIFY_STATUS_OK) else { return false }
    return state == 0
  }

  private var isOnBattery: Bool {
    guard let info = IOPSCopyPowerSourcesInfo()?.takeRetainedValue(),
      let type = IOPSGetProvidingPowerSourceType(info)?.takeUnretainedValue()
    else { return false }
    return type as String == kIOPSBatteryPowerValue
  }
}
