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
  List<SavedServer> saved = [];
  String? selected;
  final calls = <String>[];

  @override
  Future<TunnelStatus> status() async {
    statusCalls++;
    return TunnelStatus(state: state, username: 'alice', connectedAtMs: DateTime.now().millisecondsSinceEpoch, rxBytes: 2048, txBytes: 10);
  }

  @override
  Future<ServerList> servers() async => ServerList(servers: [...saved], selected: selected);

  /// Uses the link as the ID.
  @override
  Future<String> addServer(String uri) async {
    if (!uri.startsWith('simplevpn://')) throw PlatformException(code: 'bad_bootstrap');
    if (!saved.any((server) => server.id == uri)) saved.add(SavedServer(id: uri, address: '203.0.113.9'));
    selected ??= uri;
    return uri;
  }

  @override
  Future<void> renameServer(String id, String? name) async =>
      saved.singleWhere((server) => server.id == id).name = name;

  @override
  Future<void> selectServer(String id) async {
    calls.add('select $id');
    selected = id;
    if (saved.singleWhere((server) => server.id == id).username == null) state = TunnelState.signedOut;
  }

  @override
  Future<void> removeServer(String id) async {
    calls.add('remove $id');
    saved.removeWhere((server) => server.id == id);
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
  List<SavedServer>? servers,
}) async {
  final saved = servers ?? [SavedServer(id: 'a', name: 'Office', address: '203.0.113.1', username: 'alice')];
  final host = FakeHost()
    ..state = state
    ..saved = saved
    ..selected = saved.firstOrNull?.id;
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
    final (host, _) = await start(tester, servers: []);
    await tester.tap(find.text('导入引导配置'));
    await tester.pumpAndSettle();

    await tester.enterText(find.byType(TextField), 'not a link');
    await tester.tap(find.widgetWithText(FilledButton, '导入'));
    await tester.pumpAndSettle();
    expect(find.textContaining('引导配置缺失或无效'), findsOneWidget);
    expect(host.saved, isEmpty);

    await tester.enterText(find.byType(TextField), ' simplevpn://bootstrap?d=ab--\ncd_ ');
    await tester.tap(find.widgetWithText(FilledButton, '导入'));
    await tester.pumpAndSettle();
    expect(host.selected, 'simplevpn://bootstrap?d=ab--cd_');
    await tester.tap(find.text('跳过'));
    await tester.pumpAndSettle();
    expect(find.text('203.0.113.9'), findsOneWidget);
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

  List<SavedServer> two({String? second = 'bob'}) => [
    SavedServer(id: 'a', name: 'Office', address: '203.0.113.1', username: 'alice'),
    SavedServer(id: 'b', name: 'Home', address: '203.0.113.2', username: second),
  ];

  testWidgets('a connected user can switch to another server', (tester) async {
    final (host, _) = await start(tester, state: TunnelState.connected, servers: two());
    await tester.tap(find.text('Office'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Home'));
    await tester.pumpAndSettle();
    expect(host.calls, ['select b']);
    // Back on the home page, which shows the new server.
    expect(find.text('已连接'), findsOneWidget);
    expect(find.text('Home'), findsOneWidget);
    expect(find.text('Office'), findsNothing);
  });

  testWidgets('switching to a server without a sign-in warns before it disconnects', (tester) async {
    final (host, _) = await start(tester, state: TunnelState.connected, servers: two(second: null));
    await tester.tap(find.text('Office'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Home'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('取消'));
    await tester.pumpAndSettle();
    expect(host.calls, isEmpty);

    await tester.tap(find.text('Home'));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(FilledButton, '切换'));
    await tester.pumpAndSettle();
    expect(host.calls, ['select b']);
    expect(find.widgetWithText(FilledButton, '登录'), findsOneWidget);
    expect(find.text('Home'), findsOneWidget);
  });

  testWidgets('a new server gets a name and leads to the sign-in', (tester) async {
    final (host, _) = await start(tester, state: TunnelState.disconnected);
    await tester.tap(find.text('Office'));
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('添加服务器'));
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextField), 'simplevpn://bootstrap?d=x');
    await tester.tap(find.widgetWithText(FilledButton, '导入'));
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextField), ' School ');
    await tester.tap(find.widgetWithText(FilledButton, '保存'));
    await tester.pumpAndSettle();
    expect(host.saved.last.name, 'School');
    expect(host.selected, 'simplevpn://bootstrap?d=x');
    expect(find.widgetWithText(FilledButton, '登录'), findsOneWidget);
    expect(find.text('School'), findsOneWidget);
  }, variant: TargetPlatformVariant.only(TargetPlatform.windows));

  testWidgets('a name can be changed, and removed to show the address', (tester) async {
    final (host, _) = await start(tester, state: TunnelState.connected, servers: two());
    await tester.tap(find.text('Office'));
    await tester.pumpAndSettle();
    expect(find.text('203.0.113.2 · bob'), findsOneWidget);

    Future<void> rename(String name) async {
      await tester.tap(find.byTooltip('编辑名称').last);
      await tester.pumpAndSettle();
      await tester.enterText(find.byType(TextField), name);
      await tester.tap(find.widgetWithText(FilledButton, '保存'));
      await tester.pumpAndSettle();
    }

    await rename('Cabin');
    expect(find.text('Cabin'), findsOneWidget);
    await rename(' ');
    expect(host.saved.last.name, isNull);
    expect(find.text('203.0.113.2'), findsOneWidget);
    expect(find.text('bob'), findsOneWidget);
  });

  testWidgets('a server is removed only after a confirmation', (tester) async {
    final (host, _) = await start(tester, state: TunnelState.connected, servers: two());
    await tester.tap(find.text('Office'));
    await tester.pumpAndSettle();

    Future<void> remove(String answer) async {
      await tester.tap(find.byTooltip('删除').last);
      await tester.pumpAndSettle();
      expect(find.textContaining('VPN 会断开'), findsNothing);
      await tester.tap(find.text(answer).last);
      await tester.pumpAndSettle();
    }

    await remove('取消');
    expect(host.calls, isEmpty);
    await remove('删除');
    expect(host.calls, ['remove b']);
    expect(find.text('Home'), findsNothing);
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
