import 'dart:async';

import 'package:flutter/material.dart';

import '../errors.dart';
import '../format.dart';
import '../tunnel_api.g.dart';
import '../tunnel_controller.dart';
import 'diagnostics_page.dart';
import 'servers_page.dart';
import 'settings_page.dart';

class HomePage extends StatefulWidget {
  const HomePage({super.key, required this.controller});

  final TunnelController controller;

  @override
  State<HomePage> createState() => _HomePageState();
}

class _HomePageState extends State<HomePage> with RouteAware {
  TunnelController get _controller => widget.controller;
  bool _busy = false;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _controller.routes.subscribe(this, ModalRoute.of(context)!);
  }

  @override
  void dispose() {
    _controller.routes.unsubscribe(this);
    _controller.homeVisible = false;
    super.dispose();
  }

  @override
  void didPush() => _controller.homeVisible = true;

  @override
  void didPopNext() => _controller.homeVisible = true;

  @override
  void didPushNext() => _controller.homeVisible = false;

  Future<void> _toggle(bool on) async {
    setState(() => _busy = true);
    try {
      await (on ? _controller.host.start() : _controller.host.stop());
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(describeException(err))));
      }
    }
    await _controller.refresh();
    if (mounted) setState(() => _busy = false);
  }

  void _open(Widget page) => unawaited(Navigator.push(context, MaterialPageRoute<void>(builder: (_) => page)));

  @override
  Widget build(BuildContext context) {
    final status = _controller.status!;
    final colors = Theme.of(context).colorScheme;
    final text = Theme.of(context).textTheme;
    final errorCode = status.errorCode;
    final server = _controller.selectedServer;
    final connected = status.state == TunnelState.connected;
    return Scaffold(
      appBar: AppBar(
        title: const Text('SimpleVPN'),
        actions: [
          IconButton(
            tooltip: '诊断',
            icon: const Icon(Icons.monitor_heart_outlined),
            onPressed: () => _open(DiagnosticsPage(controller: _controller)),
          ),
          IconButton(
            tooltip: '设置',
            icon: const Icon(Icons.settings_outlined),
            onPressed: () => _open(SettingsPage(controller: _controller)),
          ),
        ],
      ),
      body: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: Column(
            children: [
              Icon(
                connected ? Icons.shield : Icons.shield_outlined,
                size: 96,
                color: connected ? colors.primary : colors.outline,
              ),
              const SizedBox(height: 16),
              Text(switch (status.state) {
                TunnelState.connected => '已连接',
                TunnelState.connecting => '正在连接…',
                TunnelState.waitingNetwork => '等待网络',
                TunnelState.failed => '连接失败',
                TunnelState.signedOut || TunnelState.disconnected => '未连接',
              }, style: text.headlineSmall),
              if (status.username case final username?) Text(username, style: text.bodyMedium),
              if (server != null) ...[
                const SizedBox(height: 8),
                ActionChip(
                  avatar: const Icon(Icons.dns_outlined),
                  label: Text(server.title),
                  tooltip: '切换服务器',
                  onPressed: _busy ? null : () => _open(ServersPage(controller: _controller)),
                ),
              ],
              const SizedBox(height: 24),
              Transform.scale(
                scale: 1.5,
                child: Switch(value: _controller.isTunnelOn, onChanged: _busy ? null : (on) => unawaited(_toggle(on))),
              ),
              const SizedBox(height: 24),
              if (errorCode != null)
                Text(
                  describeError(errorCode),
                  textAlign: TextAlign.center,
                  style: TextStyle(color: colors.error),
                ),
              if (connected) ...[
                _Row(
                  label: '连接时长',
                  value: formatDuration(
                    DateTime.now().difference(DateTime.fromMillisecondsSinceEpoch(status.connectedAtMs)),
                  ),
                ),
                _Row(label: '接收', value: formatBytes(status.rxBytes)),
                _Row(label: '发送', value: formatBytes(status.txBytes)),
              ],
            ],
          ),
        ),
      ),
    );
  }
}

class _Row extends StatelessWidget {
  const _Row({required this.label, required this.value});

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) => SizedBox(
    width: 280,
    child: Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: [
          Text(label),
          Text(value, style: Theme.of(context).textTheme.titleMedium),
        ],
      ),
    ),
  );
}
