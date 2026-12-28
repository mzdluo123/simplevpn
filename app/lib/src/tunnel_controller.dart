import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

import 'tunnel_api.g.dart';

/// Bootstrap link shipped with the installer; empty if users have to import one.
const _bundledBootstrap = 'assets/bootstrap.txt';

extension ServerTitle on SavedServer {
  String get title => name ?? address;
}

/// Mirrors the state of the system layer, which stays the only source of truth: the user may
/// stop the VPN in the system settings at any time.
class TunnelController extends ChangeNotifier with WidgetsBindingObserver implements TunnelEvents {
  TunnelController(this.host) {
    TunnelEvents.setUp(this);
    WidgetsBinding.instance.addObserver(this);
    unawaited(refresh());
  }

  final TunnelHost host;

  /// Lets the home page notice when another page covers it.
  final routes = RouteObserver<ModalRoute<void>>();

  /// Null until the system layer answered for the first time.
  TunnelStatus? status;

  /// Null until the system layer answered for the first time.
  ServerList? servers;

  Timer? _timer;
  bool _homeVisible = false;
  bool _foreground = true;
  bool _disposed = false;

  SavedServer? get selectedServer => servers?.servers.where((server) => server.id == servers?.selected).firstOrNull;

  /// Whether the user has switched the tunnel on, even if it does not work at the moment.
  bool get isTunnelOn => switch (status?.state) {
    TunnelState.connecting || TunnelState.connected || TunnelState.waitingNetwork => true,
    // The tunnel keeps blocking traffic after a revocation, so it can still be switched off.
    TunnelState.failed => status?.errorCode == 'device_revoked',
    TunnelState.signedOut || TunnelState.disconnected || null => false,
  };

  /// The system layer also calls this when only the servers changed.
  @override
  void onStatus(TunnelStatus status) {
    _setStatus(status);
    unawaited(_loadServers());
  }

  Future<void> refresh() => Future.wait([_loadStatus(), _loadServers()]);

  void _setStatus(TunnelStatus status) {
    this.status = status;
    notifyListeners();
    _updateTimer();
  }

  Future<void> _loadStatus() async {
    TunnelStatus status;
    try {
      status = await host.status();
    } on PlatformException catch (err) {
      status = TunnelStatus(state: TunnelState.failed, errorCode: err.code, connectedAtMs: 0, rxBytes: 0, txBytes: 0);
    }
    if (!_disposed) _setStatus(status);
  }

  Future<void> _loadServers() async {
    try {
      var list = await host.servers();
      if (list.servers.isEmpty) {
        final bundled = (await rootBundle.loadString(_bundledBootstrap)).trim();
        if (bundled.isNotEmpty) {
          await host.addServer(bundled);
          list = await host.servers();
        }
      }
      if (_disposed) return;
      servers = list;
      notifyListeners();
    } on PlatformException {
      // The status runs into the same error and explains it.
    }
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    final foreground = state == AppLifecycleState.resumed || state == AppLifecycleState.inactive;
    if (foreground == _foreground) return;
    _foreground = foreground;
    if (foreground) unawaited(refresh());
    _updateTimer();
  }

  set homeVisible(bool visible) {
    _homeVisible = visible;
    _updateTimer();
  }

  /// Traffic counters are only read while somebody can see them.
  void _updateTimer() {
    final wanted = _homeVisible && _foreground && status?.state == TunnelState.connected;
    if (!wanted) {
      _timer?.cancel();
      _timer = null;
    } else {
      _timer ??= Timer.periodic(const Duration(seconds: 1), (_) => _loadStatus());
    }
  }

  @override
  void dispose() {
    _disposed = true;
    _timer?.cancel();
    WidgetsBinding.instance.removeObserver(this);
    TunnelEvents.setUp(null);
    super.dispose();
  }
}
