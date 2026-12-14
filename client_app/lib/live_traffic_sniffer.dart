import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';

/// v5.0.0 — additive live app traffic + session token auto-capture.
///
/// The native side is an Android `VpnService` (`KavachPacketSnifferVpn`) that
/// observes outbound SNI hostnames / HTTP / WebSocket endpoints while the user
/// logs into their own authorized test account. No root is required and the
/// user must accept the Android VPN consent dialog.
///
/// This Dart wrapper also watches the clipboard for a copied `Bearer ...`,
/// `eyJ...` JWT or `session=...` token and auto-emits it so the tamper screen
/// can auto-fill the token / endpoint fields.
class CapturedTrafficEvent {
  final String host;
  final String url;
  final String method;
  final String kind;
  final int? port;
  final String? sni;
  final String? token;
  final DateTime capturedAt;

  const CapturedTrafficEvent({
    required this.host,
    required this.url,
    this.method = 'GET',
    this.kind = 'api',
    this.port,
    this.sni,
    this.token,
    required this.capturedAt,
  });

  factory CapturedTrafficEvent.fromMap(Map<dynamic, dynamic> map) {
    final host = (map['host'] ?? map['sni'] ?? '').toString();
    final url = (map['url'] ?? (host.isNotEmpty ? 'https://$host' : '')).toString();
    final portRaw = map['port'];
    final port = portRaw is int ? portRaw : int.tryParse('${portRaw ?? ''}');
    return CapturedTrafficEvent(
      host: host,
      url: url,
      method: (map['method'] ?? 'GET').toString(),
      kind: (map['kind'] ?? LiveTrafficSniffer.classifyEndpoint(url)).toString(),
      port: port,
      sni: (map['sni'] ?? '').toString(),
      token: (map['token'] ?? '').toString(),
      capturedAt: DateTime.now(),
    );
  }

  Map<String, dynamic> toJson() => {
        'host': host,
        'url': url,
        'method': method,
        'kind': kind,
        'port': port,
        'sni': sni,
        'captured_at': capturedAt.toIso8601String(),
      };
}

class CapturedSessionToken {
  final String token;
  final String masked;
  final String source;
  final String? endpoint;

  const CapturedSessionToken({
    required this.token,
    required this.masked,
    required this.source,
    this.endpoint,
  });

  Map<String, dynamic> toJson() => {
        'token_masked': masked,
        'source': source,
        'endpoint': endpoint,
      };
}

class LiveTrafficSniffer {
  LiveTrafficSniffer._();

  static final LiveTrafficSniffer instance = LiveTrafficSniffer._();

  static const MethodChannel _channel =
      MethodChannel('com.kavachscan.pro/traffic_sniffer');

  final StreamController<CapturedTrafficEvent> _events =
      StreamController<CapturedTrafficEvent>.broadcast();
  final StreamController<CapturedSessionToken> _tokens =
      StreamController<CapturedSessionToken>.broadcast();

  bool _handlerInstalled = false;
  bool _running = false;
  Timer? _clipTimer;
  String _lastClip = '';
  final Set<String> _emittedTokens = <String>{};

  bool get isSupported => Platform.isAndroid;
  bool get isRunning => _running;
  Stream<CapturedTrafficEvent> get events => _events.stream;
  Stream<CapturedSessionToken> get tokens => _tokens.stream;

  static final RegExp _bearerRegex =
      RegExp(r'Bearer\s+([A-Za-z0-9._\-]{16,})', caseSensitive: false);
  static final RegExp _jwtRegex = RegExp(
    r'eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{6,}',
  );
  static final RegExp _sessionRegex = RegExp(
    r'''(?:session|sessionid|access_token|auth_token|token)["'\s:=]+([A-Za-z0-9._\-]{16,})''',
    caseSensitive: false,
  );

  void _installHandler() {
    if (_handlerInstalled) return;
    _handlerInstalled = true;
    _channel.setMethodCallHandler((call) async {
      if (call.method == 'onTrafficEvent') {
        final raw = call.arguments;
        if (raw is Map) {
          final event = CapturedTrafficEvent.fromMap(raw);
          if (event.host.isNotEmpty || event.url.isNotEmpty) {
            _events.add(event);
          }
          final token = (event.token ?? '').trim();
          if (token.isNotEmpty) {
            _emitToken(token, 'traffic', event.url);
          }
        }
      }
      return null;
    });
  }

  Future<Map<String, dynamic>> start({bool watchClipboard = true}) async {
    _installHandler();
    if (!Platform.isAndroid) {
      return {'ok': false, 'error': 'Android-only feature'};
    }
    try {
      final res = await _channel.invokeMethod<dynamic>('startSniffer');
      final map = res is Map ? Map<dynamic, dynamic>.from(res) : const {};
      _running = map['running'] == true || map['ok'] == true;
      if (watchClipboard) startClipboardWatch();
      return {
        'ok': _running,
        'running': _running,
        'result': map,
      };
    } on MissingPluginException {
      return {'ok': false, 'error': 'Native traffic sniffer not available in this build'};
    } catch (e) {
      return {'ok': false, 'error': e.toString().replaceAll('Exception: ', '')};
    }
  }

  Future<Map<String, dynamic>> stop() async {
    stopClipboardWatch();
    if (!Platform.isAndroid) {
      _running = false;
      return {'ok': false, 'error': 'Android-only feature'};
    }
    try {
      await _channel.invokeMethod<dynamic>('stopSniffer');
      _running = false;
      return {'ok': true, 'running': false};
    } on MissingPluginException {
      _running = false;
      return {'ok': false, 'error': 'Native traffic sniffer not available in this build'};
    } catch (e) {
      _running = false;
      return {'ok': false, 'error': e.toString().replaceAll('Exception: ', '')};
    }
  }

  /// Polls the clipboard every 3 seconds for a copied session/bearer token.
  void startClipboardWatch() {
    if (_clipTimer != null) return;
    _clipTimer = Timer.periodic(const Duration(seconds: 3), (_) async {
      try {
        final data = await Clipboard.getData('text/plain');
        final text = (data?.text ?? '').trim();
        if (text.isEmpty || text == _lastClip) return;
        _lastClip = text;
        final token = extractToken(text);
        if (token != null && token.isNotEmpty) {
          _emitToken(token, 'clipboard', null);
        }
      } catch (_) {
        // Clipboard access can be denied in the background; simply retry.
      }
    });
  }

  void stopClipboardWatch() {
    _clipTimer?.cancel();
    _clipTimer = null;
  }

  void _emitToken(String token, String source, String? endpoint) {
    if (_emittedTokens.contains(token)) return;
    _emittedTokens.add(token);
    if (_emittedTokens.length > 50) {
      _emittedTokens.remove(_emittedTokens.first);
    }
    _tokens.add(CapturedSessionToken(
      token: token,
      masked: maskToken(token),
      source: source,
      endpoint: endpoint,
    ));
  }

  static String? extractToken(String text) {
    final raw = (text ?? '').trim();
    if (raw.isEmpty) return null;
    final bearer = _bearerRegex.firstMatch(raw);
    if (bearer != null) return bearer.group(1);
    final jwt = _jwtRegex.firstMatch(raw);
    if (jwt != null) return jwt.group(0);
    final session = _sessionRegex.firstMatch(raw);
    if (session != null) return session.group(1);
    return null;
  }

  static String maskToken(String token) {
    final value = (token ?? '').trim();
    if (value.isEmpty) return '';
    if (value.length <= 12) return '${value.substring(0, 2)}••••';
    return '${value.substring(0, 6)}••••••${value.substring(value.length - 4)}';
  }

  static String classifyEndpoint(String url) {
    final low = (url ?? '').toLowerCase();
    if (RegExp(r'login|signin|sign-in|/auth|/h5|#/login|otp').hasMatch(low)) {
      return 'login';
    }
    if (RegExp(r'recharge|deposit|credit|order|pay|claim|bonus|withdraw|payout|topup')
        .hasMatch(low)) {
      return 'payment';
    }
    if (RegExp(r'wallet|balance|userinfo|user-info|profile|coins|points')
        .hasMatch(low)) {
      return 'wallet';
    }
    if (RegExp(r'game|spin|bet|result|leaderboard').hasMatch(low)) {
      return 'game';
    }
    return 'api';
  }

  void dispose() {
    stopClipboardWatch();
    _running = false;
  }
}
