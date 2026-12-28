import 'package:pigeon/pigeon.dart';

// Regenerate with: dart run pigeon --input pigeons/tunnel.dart
@ConfigurePigeon(
  PigeonOptions(
    dartOut: 'lib/src/tunnel_api.g.dart',
    dartPackageName: 'simplevpn',
    kotlinOut: 'android/app/src/main/kotlin/com/rainchan/simplevpn/TunnelApi.g.kt',
    kotlinOptions: KotlinOptions(package: 'com.rainchan.simplevpn'),
    swiftOut: 'apple/Shared/TunnelApi.g.swift',
    cppHeaderOut: 'windows/runner/tunnel_api.g.h',
    cppSourceOut: 'windows/runner/tunnel_api.g.cpp',
    cppOptions: CppOptions(namespace: 'simplevpn'),
  ),
)
enum TunnelState {
  signedOut,
  disconnected,
  connecting,
  connected,
  waitingNetwork,
  failed,
}

class TunnelStatus {
  TunnelStatus({
    required this.state,
    this.errorCode,
    this.username,
    required this.connectedAtMs,
    required this.rxBytes,
    required this.txBytes,
  });

  TunnelState state;

  /// One of the core's error codes, for example `device_revoked`.
  String? errorCode;
  String? username;
  int connectedAtMs;
  int rxBytes;
  int txBytes;
}

class ProbeResult {
  ProbeResult({required this.idleSeconds, required this.alive});

  int idleSeconds;
  bool alive;
}

class TunnelSettings {
  TunnelSettings({required this.startOnBoot, required this.powerSaving});

  /// Connect when the device starts.
  bool startOnBoot;

  /// Batch small background writes while the screen is off.
  bool powerSaving;
}

class SavedServer {
  SavedServer({required this.id, this.name, required this.address, this.username});

  String id;

  /// Null until the user chooses one; the interface then shows the address.
  String? name;

  /// Address of the first endpoint: an IP address or a domain name.
  String address;

  /// Null while this device is not signed in there.
  String? username;
}

class ServerList {
  ServerList({required this.servers, this.selected});

  List<SavedServer> servers;

  /// ID of the server that everything else refers to. Null only while there is none.
  String? selected;
}

/// Implemented by the system layer. Failures arrive as `PlatformException` whose `code` is one
/// of the core's error codes; for `device_limit`, `details` is a JSON array of the devices.
@HostApi()
abstract class TunnelHost {
  @async
  ServerList servers();

  /// Saves the server of a bootstrap link or its JSON form and returns its ID, which is an old one
  /// if the same configuration is already saved. Only the first server is selected as well.
  @async
  String addServer(String uri);

  @async
  void renameServer(String id, String? name);

  /// Moves a running tunnel to the server, or stops it if this device is not signed in there.
  @async
  void selectServer(String id);

  /// Signs out there, if necessary, and forgets the server. Only the tunnel to this server stops.
  @async
  void removeServer(String id);

  /// Signs in. [replaceDevice] is the ID of a device to remove when the account is at its limit.
  @async
  void login(String username, String password, String deviceName, String? replaceDevice);

  @async
  void logout();

  @async
  void start();

  @async
  void stop();

  @async
  TunnelStatus status();

  /// Measures the idle timeout of the current network and reports it to the server.
  @async
  List<ProbeResult> runProbe(int maxSeconds);

  /// Recent log lines without keys, passwords, domains or addresses.
  @async
  String exportLogs();

  @async
  TunnelSettings settings();

  @async
  void updateSettings(TunnelSettings settings);

  /// A name for this device to suggest at sign-in.
  @async
  String deviceName();
}

@FlutterApi()
abstract class TunnelEvents {
  void onStatus(TunnelStatus status);
}
