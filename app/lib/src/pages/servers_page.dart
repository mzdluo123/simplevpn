import 'dart:async';

import 'package:flutter/material.dart';

import '../errors.dart';
import '../tunnel_api.g.dart';
import '../tunnel_controller.dart';
import 'bootstrap_page.dart';

/// Lets the user import a server, and name it if it is new. Null if there is none in the end.
Future<({SavedServer server, bool isNew})?> importServer(BuildContext context, TunnelController controller) async {
  SavedServer? find(String id) => controller.servers?.servers.where((server) => server.id == id).firstOrNull;

  final known = {...?controller.servers?.servers.map((server) => server.id)};
  final id = await Navigator.push<String>(
    context,
    MaterialPageRoute(builder: (_) => BootstrapPage(host: controller.host)),
  );
  if (id == null) return null;
  await controller.refresh();
  final server = find(id);
  if (server == null) return null;
  if (known.contains(id)) return (server: server, isNew: false);
  if (context.mounted) {
    final name = await _askName(context, server, cancel: '跳过');
    if (name != null && name.isNotEmpty) {
      try {
        await controller.host.renameServer(id, name);
      } catch (err) {
        if (context.mounted) _showError(context, err);
      }
      await controller.refresh();
    }
  }
  return (server: find(id) ?? server, isNew: true);
}

/// Null if the user changed nothing, and empty if the server shall have no name.
Future<String?> _askName(BuildContext context, SavedServer server, {String cancel = '取消'}) => showDialog<String>(
  context: context,
  builder: (_) => _NameDialog(server: server, cancel: cancel),
);

void _showError(BuildContext context, Object error) =>
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(describeException(error))));

/// Lists the saved servers. Choosing one leads back to the first page, which shows its state.
class ServersPage extends StatefulWidget {
  const ServersPage({super.key, required this.controller});

  final TunnelController controller;

  @override
  State<ServersPage> createState() => _ServersPageState();
}

class _ServersPageState extends State<ServersPage> {
  bool _busy = false;

  TunnelController get _controller => widget.controller;

  /// Returns whether [change] succeeded. Shows the error otherwise.
  Future<bool> _run(Future<void> Function() change) async {
    setState(() => _busy = true);
    Object? error;
    try {
      await change();
    } catch (err) {
      error = err;
    }
    // Even a failed change may have done something, for example stopped the tunnel.
    await _controller.refresh();
    if (!mounted) return false;
    setState(() => _busy = false);
    if (error != null) _showError(context, error);
    return error == null;
  }

  Future<bool> _confirm({required String title, required String text, required String action}) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(title),
        content: Text(text),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('取消')),
          FilledButton(onPressed: () => Navigator.pop(context, true), child: Text(action)),
        ],
      ),
    );
    return confirmed == true && mounted;
  }

  Future<void> _select(SavedServer server) async {
    if (server.id != _controller.servers?.selected) {
      final disconnects = _controller.isTunnelOn && server.username == null;
      if (disconnects &&
          !await _confirm(title: '断开当前连接？', text: '此设备还没有登录“${server.title}”。切换后 VPN 会断开，登录后需要重新连接。', action: '切换')) {
        return;
      }
      if (!await _run(() => _controller.host.selectServer(server.id))) return;
    }
    if (mounted) Navigator.popUntil(context, (route) => route.isFirst);
  }

  Future<void> _add() async {
    final imported = await importServer(context, _controller);
    if (imported == null || !mounted) return;
    final (:server, :isNew) = imported;
    if (isNew) return _select(server);
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('这个服务器已保存为“${server.title}”。')));
  }

  Future<void> _rename(SavedServer server) async {
    final name = await _askName(context, server);
    if (name == null || name == (server.name ?? '') || !mounted) return;
    await _run(() => _controller.host.renameServer(server.id, name.isEmpty ? null : name));
  }

  Future<void> _remove(SavedServer server) async {
    final disconnects = _controller.isTunnelOn && server.id == _controller.servers?.selected;
    final confirmed = await _confirm(
      title: '删除“${server.title}”？',
      text:
          '${disconnects ? 'VPN 会断开。' : ''}'
          '${server.username == null ? '' : '此设备会退出登录，密钥会被删除。'}'
          '再次使用需要重新导入引导配置。',
      action: '删除',
    );
    if (confirmed) await _run(() => _controller.host.removeServer(server.id));
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(
      title: const Text('服务器'),
      actions: [
        IconButton(tooltip: '添加服务器', icon: const Icon(Icons.add), onPressed: _busy ? null : () => unawaited(_add())),
      ],
      bottom: _busy ? const PreferredSize(preferredSize: Size.fromHeight(4), child: LinearProgressIndicator()) : null,
    ),
    body: ListenableBuilder(
      listenable: _controller,
      builder: (context, _) {
        final list = _controller.servers;
        if (list == null || list.servers.isEmpty) {
          return const Center(child: Text('还没有服务器，请点击右上角添加。'));
        }
        return ListView(
          children: [
            for (final server in list.servers)
              ListTile(
                enabled: !_busy,
                selected: server.id == list.selected,
                leading: Icon(server.id == list.selected ? Icons.radio_button_checked : Icons.radio_button_unchecked),
                title: Text(server.title),
                subtitle: Text([if (server.name != null) server.address, server.username ?? '未登录'].join(' · ')),
                onTap: () => unawaited(_select(server)),
                trailing: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    IconButton(
                      tooltip: '编辑名称',
                      icon: const Icon(Icons.edit_outlined),
                      onPressed: _busy ? null : () => unawaited(_rename(server)),
                    ),
                    IconButton(
                      tooltip: '删除',
                      icon: const Icon(Icons.delete_outline),
                      onPressed: _busy ? null : () => unawaited(_remove(server)),
                    ),
                  ],
                ),
              ),
          ],
        );
      },
    ),
  );
}

/// Pops the new name, which is empty to show the address.
class _NameDialog extends StatefulWidget {
  const _NameDialog({required this.server, required this.cancel});

  final SavedServer server;
  final String cancel;

  @override
  State<_NameDialog> createState() => _NameDialogState();
}

class _NameDialogState extends State<_NameDialog> {
  late final _name = TextEditingController(text: widget.server.name);

  @override
  void dispose() {
    _name.dispose();
    super.dispose();
  }

  void _save() => Navigator.pop(context, _name.text.trim());

  @override
  Widget build(BuildContext context) => AlertDialog(
    title: const Text('服务器名称'),
    content: TextField(
      controller: _name,
      autofocus: true,
      maxLength: 40,
      onSubmitted: (_) => _save(),
      decoration: InputDecoration(hintText: widget.server.address, helperText: '留空时显示服务器地址'),
    ),
    actions: [
      TextButton(onPressed: () => Navigator.pop(context), child: Text(widget.cancel)),
      FilledButton(onPressed: _save, child: const Text('保存')),
    ],
  );
}
