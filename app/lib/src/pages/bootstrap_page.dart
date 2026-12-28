import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:mobile_scanner/mobile_scanner.dart';

import '../errors.dart';
import '../tunnel_api.g.dart';

/// Imports a bootstrap link by camera, keyboard or clipboard. Pops `true` after a successful import.
class BootstrapPage extends StatefulWidget {
  const BootstrapPage({super.key, required this.host});

  final TunnelHost host;

  @override
  State<BootstrapPage> createState() => _BootstrapPageState();
}

class _BootstrapPageState extends State<BootstrapPage> {
  static final _hasScanner = defaultTargetPlatform != TargetPlatform.windows;

  final _link = TextEditingController();
  bool _busy = false;
  String? _rejected;
  String? _error;

  @override
  void dispose() {
    _link.dispose();
    super.dispose();
  }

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

  Future<void> _importLink() async {
    _rejected = null;
    // Terminals and messengers wrap long links. Neither form of the configuration needs spaces.
    await _import(_link.text.replaceAll(RegExp(r'\s'), ''));
  }

  Future<void> _paste() async {
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    if (!mounted) return;
    _link.text = data?.text ?? '';
    await _importLink();
  }

  @override
  Widget build(BuildContext context) {
    final error = _error;
    return Scaffold(
      appBar: AppBar(title: const Text('导入引导配置')),
      body: SingleChildScrollView(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            if (_hasScanner)
              SizedBox(
                height: 320,
                child: MobileScanner(
                  onDetect: (capture) => unawaited(_import(capture.barcodes.firstOrNull?.rawValue)),
                  errorBuilder: (context, _) => const Center(child: Text('无法使用相机，请改为输入链接。')),
                ),
              ),
            SafeArea(
              top: false,
              minimum: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  TextField(
                    controller: _link,
                    minLines: 1,
                    maxLines: 4,
                    keyboardType: TextInputType.url,
                    textInputAction: TextInputAction.done,
                    autocorrect: false,
                    enableSuggestions: false,
                    // Would replace characters of the link.
                    smartDashesType: SmartDashesType.disabled,
                    smartQuotesType: SmartQuotesType.disabled,
                    onSubmitted: (_) => unawaited(_importLink()),
                    decoration: InputDecoration(
                      labelText: '引导链接',
                      hintText: 'simplevpn://bootstrap?d=…',
                      border: const OutlineInputBorder(),
                      suffixIcon: IconButton(
                        tooltip: '粘贴并导入',
                        onPressed: () => unawaited(_paste()),
                        icon: const Icon(Icons.content_paste),
                      ),
                    ),
                  ),
                  if (error != null) ...[
                    const SizedBox(height: 16),
                    Text(error, style: TextStyle(color: Theme.of(context).colorScheme.error)),
                  ],
                  const SizedBox(height: 16),
                  FilledButton(onPressed: () => unawaited(_importLink()), child: const Text('导入')),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}
