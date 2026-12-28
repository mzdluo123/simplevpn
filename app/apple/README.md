# iOS and macOS

| Folder | Content |
| --- | --- |
| `Shared/` | App side of the Pigeon interface, and what app and provider share |
| `PacketTunnel/` | The packet tunnel provider: an app extension on iOS, a system extension on macOS |
| `Tunnel/` | Module map for the C interface of the core |
| `Frameworks/` | `Tunnel.xcframework`, built by `scripts/build-apple.sh core` |

The targets in both Xcode projects are defined by `configure_xcode.rb`. After changing it, run
`gem install --user-install xcodeproj && ruby app/apple/configure_xcode.rb`.

## Signing setup

Flutter 3.41 or later, Xcode 15 or later and a paid Apple Developer account are required. Register two App IDs with these capabilities:

| App ID | iOS | macOS |
| --- | --- | --- |
| `com.rainchan.simplevpn` | Network Extensions, Keychain Sharing | Network Extensions, System Extension, App Groups |
| `com.rainchan.simplevpn.PacketTunnel` | Network Extensions, Keychain Sharing | Network Extensions, App Groups |

Then create `app/apple/Signing.xcconfig`, which is not checked in:

```
DEVELOPMENT_TEAM = ABCDE12345
// Names of the Developer ID provisioning profiles, only for macOS releases
MACOS_APP_PROFILE = SimpleVPN Developer ID
MACOS_EXTENSION_PROFILE = SimpleVPN PacketTunnel Developer ID
```

iOS and macOS debug builds use automatic signing.

## iOS

Network extensions do not run in the simulator; use a device.

- **Ad Hoc**: register the device UDIDs, then `scripts/build-apple.sh ios --export-method ad-hoc`.
  Install the `.ipa` from `app/build/ios/ipa` with Apple Configurator or a device management system.
- **TestFlight**: `scripts/build-apple.sh ios`, then upload the `.ipa` with Transporter. Answer the
  export compliance question: the app contains encryption that is not part of the system.

## macOS

Create a "Developer ID Application" certificate and a Developer ID provisioning profile for each
App ID, and enter the profile names above.

```bash
scripts/build-apple.sh macos
cd app/build/macos/Build/Products/Release
codesign --verify --deep --strict simplevpn.app
ditto -c -k --keepParent simplevpn.app simplevpn.zip
# Once: xcrun notarytool store-credentials simplevpn --apple-id … --team-id …
xcrun notarytool submit simplevpn.zip --keychain-profile simplevpn --wait
xcrun stapler staple simplevpn.app
```

Distribute the stapled app. It must be in `/Applications`, or macOS refuses to load the system
extension. At the first sign-in the user approves the extension in the system settings and signs in
again. Increase the build number in `pubspec.yaml` with every release, or an installed extension
is not replaced. Before deleting the app, choose "卸载系统扩展…" in the app menu.

Debug builds load the extension only from `/Applications` as well.

## Behavior worth knowing

- **Signing in** starts a VPN session that only talks to the server, without routes. The app fetches
  the result from it and ends it, so the VPN is disconnected afterwards.
- **Servers**: the app keeps the list and who is signed in where. All servers share one VPN
  configuration, which carries the ID of the selected one, because the system also starts the provider
  without the app. Removing another server while connected goes through the running provider.
- **The profiles** with the private keys never reach the app. iOS keeps them in the keychain; on macOS
  they are files in the container of the extension that only root can read. `ProfileStore.swift`
  explains why.
- **Start on boot** is an on-demand rule. Disconnecting removes the rule until the next connect,
  because the system would otherwise reconnect at once.
- **Sleep**: a Mac closes all outer connections. An iPhone keeps them, for push messages.
- **Power saving** batches small writes while the device sleeps, and on a Mac also while the display is
  off and it runs on battery.

## Check first on a Mac

None of this could be tested without one:

1. The release build with manual Developer ID signing; Apple's guidance re-signs outside of Xcode.
2. A session without network settings reaches "connected". Signing in depends on it.
3. `includeAllNetworks` lets the provider's own connections pass.
4. Darwin notifications from the root extension reach the sandboxed app.
5. Turning the display off on battery starts batching, and turning it on or plugging in ends it. The
   sandboxed extension must receive `com.apple.iokit.hid.displayStatus`, whose state must also be right
   before the display first changes, and the power source.
