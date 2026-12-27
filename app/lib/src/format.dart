String formatBytes(int bytes) {
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  var value = bytes.toDouble();
  var unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return unit == 0 ? '$bytes B' : '${value.toStringAsFixed(value < 10 ? 2 : 1)} ${units[unit]}';
}

String formatDuration(Duration duration) {
  String two(int value) => value.toString().padLeft(2, '0');
  return '${two(duration.inHours)}:${two(duration.inMinutes % 60)}:${two(duration.inSeconds % 60)}';
}

String formatSeconds(int seconds) {
  if (seconds < 60) return '$seconds 秒';
  final rest = seconds % 60;
  return rest == 0 ? '${seconds ~/ 60} 分钟' : '${seconds ~/ 60} 分 $rest 秒';
}
