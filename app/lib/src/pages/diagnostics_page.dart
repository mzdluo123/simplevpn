import 'dart:async';

import 'package:flutter/material.dart';

import '../copy_logs.dart';
import '../errors.dart';
import '../format.dart';
import '../tunnel_api.g.dart';
import '../tunnel_controller.dart';

class DiagnosticsPage extends StatefulWidget {
  const DiagnosticsPage({super.key, required this.controller});

  final TunnelController controller;

  @override
  State<DiagnosticsPage> createState() => _DiagnosticsPageState();
}

class _DiagnosticsPageState extends State<DiagnosticsPage> {
  static const _durations = [300, 900, 1800];

  int _maxSeconds = _durations.first;
  bool _probing = false;
  List<ProbeResult>? _results;
  String? _probeError;

  Future<void> _probe() async {
    setState(() {
      _probing = true;
      _results = null;
      _probeError = null;
    });
    try {
      _results = await widget.controller.host.runProbe(_maxSeconds);
    } catch (err) {
      _probeError = describeException(err);
    }
    if (mounted) setState(() => _probing = false);
  }

  String _summary(List<ProbeResult> results) {
    final alive = results.takeWhile((result) => result.alive).lastOrNull;
    final failed = results.where((result) => !result.alive).firstOrNull;
    if (alive == null) return '空闲 ${formatSeconds(results.first.idleSeconds)}后连接已断开。';
    if (failed == null) return '空闲 ${formatSeconds(alive.idleSeconds)}后连接仍然有效，已上报服务器。';
    return '空闲超时在 ${formatSeconds(alive.idleSeconds)}到 ${formatSeconds(failed.idleSeconds)}之间，已上报服务器。';
  }

  @override
  Widget build(BuildContext context) {
    final titles = Theme.of(context).textTheme.titleMedium;
    return Scaffold(
      appBar: AppBar(title: const Text('诊断')),
      body: ListenableBuilder(
        listenable: widget.controller,
        builder: (context, _) {
          final status = widget.controller.status;
          final connected = status?.state == TunnelState.connected;
          final errorCode = status?.errorCode;
          final results = _results;
          return ListView(
            padding: const EdgeInsets.all(16),
            children: [
              Text('空闲超时', style: titles),
              const SizedBox(height: 8),
              const Text(
                '测量没有数据时连接能保持多久，服务器据此减少保活次数。'
                'Wi-Fi 和蜂窝网络请各测一次。测量期间请保持本页打开，不要切换网络。',
              ),
              const SizedBox(height: 12),
              SegmentedButton<int>(
                segments: [
                  for (final seconds in _durations)
                    ButtonSegment(value: seconds, label: Text('最长 ${formatSeconds(seconds)}')),
                ],
                selected: {_maxSeconds},
                onSelectionChanged: _probing ? null : (value) => setState(() => _maxSeconds = value.first),
              ),
              const SizedBox(height: 12),
              FilledButton(
                onPressed: connected && !_probing ? () => unawaited(_probe()) : null,
                child: Text(_probing ? '正在测量…' : (connected ? '开始测量' : '连接后才能测量')),
              ),
              if (_probing) const Padding(padding: EdgeInsets.only(top: 12), child: LinearProgressIndicator()),
              if (_probeError case final error?)
                Padding(
                  padding: const EdgeInsets.only(top: 12),
                  child: Text(error, style: TextStyle(color: Theme.of(context).colorScheme.error)),
                ),
              if (results != null && results.isNotEmpty) ...[
                const SizedBox(height: 12),
                Text(_summary(results)),
                for (final result in results)
                  ListTile(
                    dense: true,
                    leading: Icon(result.alive ? Icons.check : Icons.close),
                    title: Text('空闲 ${formatSeconds(result.idleSeconds)}'),
                    trailing: Text(result.alive ? '有效' : '已断开'),
                  ),
              ],
              const Divider(height: 32),
              Text('最近错误', style: titles),
              const SizedBox(height: 8),
              Text(errorCode == null ? '无' : describeError(errorCode)),
              const Divider(height: 32),
              Text('日志', style: titles),
              const SizedBox(height: 8),
              OutlinedButton.icon(
                onPressed: () => unawaited(copyLogs(context, widget.controller.host)),
                icon: const Icon(Icons.copy),
                label: const Text('导出到剪贴板'),
              ),
            ],
          );
        },
      ),
    );
  }
}
