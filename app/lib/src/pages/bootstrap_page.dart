import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:mobile_scanner/mobile_scanner.dart';

import '../errors.dart';
import '../tunnel_api.g.dart';

/// Imports a bootstrap link by camera or clipboard. Pops `true` after a successful import.
class BootstrapPage extends StatefulWidget {
  const BootstrapPage({super.key, required this.host});

  final TunnelHost host;

  @override
  State<BootstrapPage> createState() => _BootstrapPageState();
}

class _BootstrapPageState extends State<BootstrapPage> {
  static final _hasScanner = defaultTargetPlatform != TargetPlatform.windows;

  bool _busy = false;
  String? _rejected;
  String? _error;

  Future<void> _import(String? text) async {
    // The camera reports the same code many times per second.
    if (_busy || text == null || text == _rejected) return;
    _busy = true;
    try {
      await widget.host.importBootstrap(text);
      if (mounted) Navigator.pop(context, true);
    } catch (err) {
      _rejected = text;
      if (mounted) setState(() => _error = describeException(err));
    } finally {
      _busy = false;
    }
  }

  Future<void> _paste() async {
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    _rejected = null;
    await _import(data?.text ?? '');
  }

  @override
  Widget build(BuildContext context) {
    final error = _error;
    return Scaffold(
      appBar: AppBar(title: const Text('导入引导配置')),
      body: Column(
        children: [
          Expanded(
            child: _hasScanner
                ? MobileScanner(
                    onDetect: (capture) => unawaited(_import(capture.barcodes.firstOrNull?.rawValue)),
                    errorBuilder: (context, _) => const Center(child: Text('无法使用相机，请改为粘贴链接。')),
                  )
                : const Center(child: Text('复制管理员提供的链接，然后点击下方按钮。')),
          ),
          if (error != null)
            Padding(
              padding: const EdgeInsets.all(16),
              child: Text(error, style: TextStyle(color: Theme.of(context).colorScheme.error)),
            ),
          SafeArea(
            minimum: const EdgeInsets.all(16),
            child: FilledButton.tonalIcon(
              onPressed: () => unawaited(_paste()),
              icon: const Icon(Icons.content_paste),
              label: const Text('粘贴链接'),
            ),
          ),
        ],
      ),
    );
  }
}
