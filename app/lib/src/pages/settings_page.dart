import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import '../android_api.g.dart';
import '../errors.dart';
import '../tunnel_api.g.dart';
import '../tunnel_controller.dart';

class SettingsPage extends StatefulWidget {
  const SettingsPage({super.key, required this.controller});

  final TunnelController controller;

  @override
  State<SettingsPage> createState() => _SettingsPageState();
}

class _SettingsPageState extends State<SettingsPage> with WidgetsBindingObserver {
  static final _android = defaultTargetPlatform == TargetPlatform.android;

  TunnelSettings? _settings;

  /// Android only; null elsewhere.
  bool? _batteryExempt;
  bool _signingOut = false;

  TunnelHost get _host => widget.controller.host;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    unawaited(_load());
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  /// The user may come back from the system's battery dialog.
  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) unawaited(_load());
  }

  Future<void> _load() async {
    try {
      final settings = await _host.settings();
      final exempt = _android ? await AndroidPower().isExempt() : null;
      if (mounted) {
        setState(() {
          _settings = settings;
          _batteryExempt = exempt;
        });
      }
    } catch (err) {
      _show(err);
    }
  }

  void _show(Object error) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(describeException(error))));
  }

  Future<void> _update(TunnelSettings settings) async {
    setState(() => _settings = settings);
    try {
      await _host.updateSettings(settings);
    } catch (err) {
      _show(err);
      await _load();
    }
  }

  Future<void> _logout() async {
    final server = widget.controller.selectedServer;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(server == null ? '退出登录？' : '退出“${server.title}”？'),
        content: const Text('此设备在这个服务器上的密钥和配置会被删除，再次使用需要输入密码。'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('取消')),
          FilledButton(onPressed: () => Navigator.pop(context, true), child: const Text('退出登录')),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;
    setState(() => _signingOut = true);
    try {
      await _host.logout();
    } catch (err) {
      _show(err);
    }
    await widget.controller.refresh();
    if (!mounted) return;
    setState(() => _signingOut = false);
    if (widget.controller.status?.state == TunnelState.signedOut) {
      Navigator.popUntil(context, (route) => route.isFirst);
    }
  }

  @override
  Widget build(BuildContext context) {
    final settings = _settings;
    return Scaffold(
      appBar: AppBar(title: const Text('设置')),
      body: ListView(
        children: [
          if (settings != null) ...[
            SwitchListTile(
              title: const Text('开机启动'),
              subtitle: switch (defaultTargetPlatform) {
                TargetPlatform.android => const Text('也可以在系统设置中开启“始终开启的 VPN”'),
                TargetPlatform.iOS || TargetPlatform.macOS => const Text('有网络时由系统自动连接'),
                _ => null,
              },
              value: settings.startOnBoot,
              onChanged: (value) =>
                  unawaited(_update(TunnelSettings(startOnBoot: value, powerSaving: settings.powerSaving))),
            ),
            SwitchListTile(
              title: const Text('省电策略'),
              subtitle: const Text('熄屏后把零散的小数据合并发送，最多延迟 1 秒'),
              value: settings.powerSaving,
              onChanged: (value) =>
                  unawaited(_update(TunnelSettings(startOnBoot: settings.startOnBoot, powerSaving: value))),
            ),
          ],
          if (_batteryExempt case final exempt?)
            ListTile(
              title: const Text('电池优化'),
              subtitle: Text(exempt ? '已允许在后台持续运行' : '如果熄屏后收不到消息，点击这里允许在后台持续运行'),
              enabled: !exempt,
              onTap: () => unawaited(AndroidPower().requestExemption()),
            ),
          const Divider(),
          ListTile(
            leading: const Icon(Icons.logout),
            title: Text(_signingOut ? '正在退出…' : '退出登录'),
            subtitle: switch (widget.controller.status?.username) {
              final username? => Text(username),
              null => null,
            },
            enabled: !_signingOut,
            onTap: () => unawaited(_logout()),
          ),
        ],
      ),
    );
  }
}
