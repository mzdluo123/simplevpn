import 'package:pigeon/pigeon.dart';

// Regenerate with: dart run pigeon --input pigeons/android.dart
@ConfigurePigeon(
  PigeonOptions(
    dartOut: 'lib/src/android_api.g.dart',
    dartPackageName: 'simplevpn',
    kotlinOut: 'android/app/src/main/kotlin/com/rainchan/simplevpn/AndroidApi.g.kt',
    kotlinOptions: KotlinOptions(package: 'com.rainchan.simplevpn', errorClassName: 'AndroidApiError'),
  ),
)
/// Android only: Doze may suspend the tunnel, in which case the user can exempt the app.
@HostApi()
abstract class AndroidPower {
  bool isExempt();

  /// Opens the system dialog that asks for the exemption.
  void requestExemption();
}
