import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

import 'tunnel_api.g.dart';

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

  Timer? _timer;
  bool _homeVisible = false;
  bool _foreground = true;

  @override
  void onStatus(TunnelStatus status) {
    this.status = status;
    notifyListeners();
    _updateTimer();
  }

  Future<void> refresh() async {
    try {
      onStatus(await host.status());
    } on PlatformException catch (err) {
      onStatus(TunnelStatus(state: TunnelState.failed, errorCode: err.code, connectedAtMs: 0, rxBytes: 0, txBytes: 0));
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
      _timer ??= Timer.periodic(const Duration(seconds: 1), (_) => refresh());
    }
  }

  @override
  void dispose() {
    _timer?.cancel();
    WidgetsBinding.instance.removeObserver(this);
    TunnelEvents.setUp(null);
    super.dispose();
  }
}
