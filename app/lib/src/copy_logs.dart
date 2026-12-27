import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'errors.dart';
import 'tunnel_api.g.dart';

/// Copies the log to the clipboard and tells the user about it.
Future<void> copyLogs(BuildContext context, TunnelHost host) async {
  String message;
  try {
    await Clipboard.setData(ClipboardData(text: await host.exportLogs()));
    message = '日志已复制到剪贴板。日志不含密钥、密码、域名和访问地址。';
  } catch (err) {
    message = describeException(err);
  }
  if (context.mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(message)));
}
