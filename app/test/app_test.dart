import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:simplevpn/main.dart';
import 'package:simplevpn/src/tunnel_api.g.dart';
import 'package:simplevpn/src/tunnel_controller.dart';

class FakeHost extends TunnelHost {
  TunnelState state = TunnelState.signedOut;
  int statusCalls = 0;
  final logins = <(String, String, String?)>[];
  PlatformException? loginError;
  String? bootstrap = 'built in';

  @override
  Future<TunnelStatus> status() async {
    statusCalls++;
    return TunnelStatus(state: state, username: 'alice', connectedAtMs: DateTime.now().millisecondsSinceEpoch, rxBytes: 2048, txBytes: 10);
  }

  @override
  Future<bool> hasBootstrap() async => bootstrap != null;

  @override
  Future<void> importBootstrap(String uri) async {
    if (!uri.startsWith('simplevpn://')) throw PlatformException(code: 'bad_bootstrap');
    bootstrap = uri;
  }

  @override
  Future<String> deviceName() async => 'phone';

  @override
  Future<void> login(String username, String password, String deviceName, String? replaceDevice) async {
    logins.add((username, password, replaceDevice));
    if (loginError case final error? when replaceDevice == null) throw error;
    state = TunnelState.disconnected;
  }
}

Future<(FakeHost, TunnelController)> start(
  WidgetTester tester, {
  TunnelState state = TunnelState.signedOut,
  String? bootstrap = 'built in',
}) async {
  final host = FakeHost()
    ..state = state
    ..bootstrap = bootstrap;
  final controller = TunnelController(host);
  addTearDown(controller.dispose);
  await tester.pumpWidget(TunnelApp(controller: controller));
  await tester.pumpAndSettle();
  return (host, controller);
}

Future<void> submit(WidgetTester tester) async {
  await tester.enterText(find.byType(TextField).first, 'alice');
  await tester.enterText(find.byType(TextField).last, 'secret');
  await tester.tap(find.widgetWithText(FilledButton, '登录'));
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('a failed sign-in explains itself and clears the password', (tester) async {
    final (host, _) = await start(tester);
    host.loginError = PlatformException(code: 'bad_credentials');
    await submit(tester);
    expect(find.textContaining('用户名或密码错误'), findsOneWidget);
    expect(tester.widget<TextField>(find.byType(TextField).last).controller!.text, isEmpty);
    expect(tester.widget<TextField>(find.byType(TextField).first).controller!.text, 'alice');
  });

  // Windows has no scanner, whose plugin does not exist in tests.
  testWidgets('without a configuration the user is asked for one and can type the link', (tester) async {
    final (host, _) = await start(tester, bootstrap: null);
    await tester.tap(find.text('导入引导配置'));
    await tester.pumpAndSettle();

    await tester.enterText(find.byType(TextField), 'not a link');
    await tester.tap(find.widgetWithText(FilledButton, '导入'));
    await tester.pumpAndSettle();
    expect(find.textContaining('引导配置缺失或无效'), findsOneWidget);
    expect(host.bootstrap, isNull);

    await tester.enterText(find.byType(TextField), ' simplevpn://bootstrap?d=ab--\ncd_ ');
    await tester.tap(find.widgetWithText(FilledButton, '导入'));
    await tester.pumpAndSettle();
    expect(host.bootstrap, 'simplevpn://bootstrap?d=ab--cd_');
    expect(find.widgetWithText(FilledButton, '登录'), findsOneWidget);
    expect(find.text('导入引导配置').hitTestable(), findsNothing);
  }, variant: TargetPlatformVariant.only(TargetPlatform.windows));

  testWidgets('at the device limit the user picks a device to replace', (tester) async {
    final (host, _) = await start(tester);
    host.loginError = PlatformException(
      code: 'device_limit',
      details: jsonEncode([
        {'id': 'd1', 'name': 'old phone', 'platform': 'android', 'created_at': 1, 'last_seen': null},
      ]),
    );
    await submit(tester);
    await tester.tap(find.text('old phone'));
    await tester.pumpAndSettle();
    expect(host.logins, [('alice', 'secret', null), ('alice', 'secret', 'd1')]);
    expect(find.text('未连接'), findsOneWidget);
  });

  testWidgets('traffic is read only while the home page is visible in the foreground', (tester) async {
    final (host, controller) = await start(tester, state: TunnelState.connected);
    expect(find.text('2.00 KB'), findsOneWidget);

    Future<int> callsWithin3Seconds() async {
      final before = host.statusCalls;
      await tester.pump(const Duration(milliseconds: 3100));
      return host.statusCalls - before;
    }

    expect(await callsWithin3Seconds(), 3);
    controller.didChangeAppLifecycleState(AppLifecycleState.paused);
    expect(await callsWithin3Seconds(), 0);
    controller.didChangeAppLifecycleState(AppLifecycleState.resumed);
    expect(await callsWithin3Seconds(), greaterThanOrEqualTo(3));
    await tester.tap(find.byIcon(Icons.monitor_heart_outlined));
    await tester.pumpAndSettle();
    expect(await callsWithin3Seconds(), 0);
    await tester.tap(find.byType(BackButton));
    await tester.pumpAndSettle();
    expect(await callsWithin3Seconds(), 3);
    controller.onStatus(TunnelStatus(state: TunnelState.disconnected, connectedAtMs: 0, rxBytes: 0, txBytes: 0));
    await tester.pump();
    expect(find.text('未连接'), findsOneWidget);
    expect(await callsWithin3Seconds(), 0);
  });
}
