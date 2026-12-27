import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';

import 'src/pages/home_page.dart';
import 'src/pages/login_page.dart';
import 'src/tunnel_api.g.dart';
import 'src/tunnel_controller.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(TunnelApp(controller: TunnelController(TunnelHost())));
}

class TunnelApp extends StatelessWidget {
  const TunnelApp({super.key, required this.controller});

  final TunnelController controller;

  @override
  Widget build(BuildContext context) {
    ThemeData theme(Brightness brightness) => ThemeData(
      colorScheme: ColorScheme.fromSeed(seedColor: Colors.teal, brightness: brightness),
    );
    return MaterialApp(
      title: 'SimpleVPN',
      theme: theme(Brightness.light),
      darkTheme: theme(Brightness.dark),
      locale: const Locale('zh', 'CN'),
      supportedLocales: const [Locale('zh', 'CN')],
      localizationsDelegates: GlobalMaterialLocalizations.delegates,
      navigatorObservers: [controller.routes],
      home: ListenableBuilder(
        listenable: controller,
        builder: (context, _) => switch (controller.status?.state) {
          null => const Scaffold(body: Center(child: CircularProgressIndicator())),
          TunnelState.signedOut => LoginPage(controller: controller),
          _ => HomePage(controller: controller),
        },
      ),
    );
  }
}
