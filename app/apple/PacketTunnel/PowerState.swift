/// Decides whether small background writes are batched.
struct PowerState {
  /// The user's setting; without it the core always stays interactive.
  var saving = true
  var asleep = false
  /// Only watched on macOS. An iPhone that turns its screen off falls asleep soon after.
  var displayOff = false
  var onBattery = false

  var isInteractive: Bool {
    !(saving && (asleep || (displayOff && onBattery)))
  }
}
