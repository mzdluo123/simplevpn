import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../copy_logs.dart';
import '../errors.dart';
import '../tunnel_controller.dart';
import 'bootstrap_page.dart';
import 'servers_page.dart';

class LoginPage extends StatefulWidget {
  const LoginPage({super.key, required this.controller});

  final TunnelController controller;

  @override
  State<LoginPage> createState() => _LoginPageState();
}

class _LoginPageState extends State<LoginPage> {
  final _username = TextEditingController();
  final _password = TextEditingController();
  bool _busy = false;
  String? _error;

  @override
  void dispose() {
    _username.dispose();
    _password.dispose();
    super.dispose();
  }

  Future<void> _login() async {
    final username = _username.text.trim();
    var password = _password.text;
    if (username.isEmpty || password.isEmpty) {
      setState(() => _error = '请输入用户名和密码。');
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    String? error;
    try {
      final device = await widget.controller.host.deviceName();
      String? replace;
      while (true) {
        try {
          await widget.controller.host.login(username, password, device, replace);
          break;
        } on PlatformException catch (err) {
          if (err.code != 'device_limit' || !mounted) rethrow;
          replace = await _chooseDevice(err.details as String);
          if (replace == null) break;
        }
      }
    } catch (err) {
      error = describeException(err);
    }
    // The password is used for exactly one sign-in.
    password = '';
    if (mounted) {
      _password.clear();
      setState(() {
        _busy = false;
        _error = error;
      });
    }
    await widget.controller.refresh();
  }

  Future<String?> _chooseDevice(String json) {
    final devices = (jsonDecode(json) as List).cast<Map<String, dynamic>>();
    return showDialog<String>(
      context: context,
      builder: (context) => SimpleDialog(
        title: const Text('设备数量已达上限'),
        children: [
          const Padding(
            padding: EdgeInsets.symmetric(horizontal: 24, vertical: 8),
            child: Text('选择要移除的旧设备，它会立即断开并需要重新登录。'),
          ),
          for (final device in devices)
            SimpleDialogOption(
              onPressed: () => Navigator.pop(context, device['id'] as String),
              child: ListTile(
                contentPadding: EdgeInsets.zero,
                title: Text(device['name'] as String),
                subtitle: Text('${device['platform']} · 最近使用：${_date(device['last_seen'] as int?)}'),
              ),
            ),
        ],
      ),
    );
  }

  String _date(int? seconds) => seconds == null
      ? '从未'
      : MaterialLocalizations.of(context).formatShortDate(DateTime.fromMillisecondsSinceEpoch(seconds * 1000));

  Future<void> _openBootstrap() async {
    final server = await Navigator.push<String>(
      context,
      MaterialPageRoute(builder: (_) => BootstrapPage(host: widget.controller.host)),
    );
    if (server == null) return;
    await widget.controller.refresh();
    if (!mounted) return;
    setState(() => _error = null);
    ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('引导配置已导入。')));
  }

  Future<void> _openServers() async {
    final before = widget.controller.servers?.selected;
    await Navigator.push(context, MaterialPageRoute<void>(builder: (_) => ServersPage(controller: widget.controller)));
    // The error and the input belong to the old server.
    if (!mounted || widget.controller.servers?.selected == before) return;
    _username.clear();
    _password.clear();
    setState(() => _error = null);
  }

  @override
  Widget build(BuildContext context) {
    final error = _error;
    final loaded = widget.controller.servers != null;
    final serverTile = switch (widget.controller.selectedServer) {
      final server? => ListTile(
        leading: const Icon(Icons.dns_outlined),
        title: Text(server.name),
        subtitle: const Text('切换或添加服务器'),
        trailing: const Icon(Icons.chevron_right),
        enabled: !_busy,
        onTap: () => unawaited(_openServers()),
      ),
      null => ListTile(
        leading: const Icon(Icons.qr_code_scanner),
        title: const Text('导入引导配置'),
        subtitle: const Text('首次登录前，扫描管理员提供的二维码或输入链接'),
        enabled: !_busy,
        onTap: () => unawaited(_openBootstrap()),
      ),
    };
    return Scaffold(
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 400),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Text('登录', style: Theme.of(context).textTheme.headlineMedium),
                  const SizedBox(height: 24),
                  if (loaded) ...[
                    Card.outlined(margin: EdgeInsets.zero, clipBehavior: Clip.antiAlias, child: serverTile),
                    const SizedBox(height: 16),
                  ],
                  TextField(
                    controller: _username,
                    enabled: !_busy,
                    autocorrect: false,
                    textInputAction: TextInputAction.next,
                    decoration: const InputDecoration(labelText: '用户名', border: OutlineInputBorder()),
                  ),
                  const SizedBox(height: 16),
                  TextField(
                    controller: _password,
                    enabled: !_busy,
                    obscureText: true,
                    autocorrect: false,
                    enableSuggestions: false,
                    onSubmitted: (_) => unawaited(_login()),
                    decoration: const InputDecoration(labelText: '密码', border: OutlineInputBorder()),
                  ),
                  if (error != null) ...[
                    const SizedBox(height: 16),
                    Text(error, style: TextStyle(color: Theme.of(context).colorScheme.error)),
                  ],
                  const SizedBox(height: 24),
                  FilledButton(
                    onPressed: _busy ? null : () => unawaited(_login()),
                    child: Text(_busy ? '正在登录…' : '登录'),
                  ),
                  const SizedBox(height: 16),
                  ExpansionTile(
                    title: const Text('高级'),
                    shape: const Border(),
                    children: [
                      ListTile(
                        leading: const Icon(Icons.copy),
                        title: const Text('导出日志'),
                        subtitle: const Text('登录有问题时，把日志发给管理员'),
                        onTap: () => unawaited(copyLogs(context, widget.controller.host)),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
