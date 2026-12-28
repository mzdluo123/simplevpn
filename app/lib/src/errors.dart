import 'package:flutter/services.dart';

/// What went wrong and what to do about it, for the core's error codes.
String describeError(String code, {Object? details}) => switch (code) {
  'bad_credentials' => '用户名或密码错误，请重新输入。',
  'too_many_attempts' => '尝试次数过多，请在 ${details ?? 30} 秒后再试。',
  'device_limit' => '设备数量已达上限，请选择要移除的旧设备。',
  'device_revoked' => '此设备已被移除，请退出登录后重新登录。',
  'unreachable' => '无法连接服务器，请检查网络。如果一直如此，请联系管理员。',
  'no_network' => '没有网络，恢复后会自动连接。',
  'bad_bootstrap' => '引导配置缺失或无效，请扫描管理员提供的二维码，或输入完整的引导链接。',
  'server_error' => '服务器出错，请稍后再试或联系管理员。',
  'update_required' => '当前版本过旧，请安装新版本。',
  'not_signed_in' => '登录信息已失效，请重新登录。',
  'permission_denied' => '需要允许创建 VPN 连接才能使用。',
  'service_unavailable' => '后台服务没有运行，请重启电脑或重新安装。',
  _ => '发生错误（$code），请导出日志并联系管理员。',
};

String describeException(Object error) =>
    error is PlatformException ? describeError(error.code, details: error.details) : describeError('internal');
