import 'dart:convert';
import 'dart:typed_data';

import 'package:archive/archive.dart';

/// v4.9.4 - instant on-device APK / DEX / JS / assets URL extractor.
///
/// Parses the APK ZIP locally (no 41 MB upload), pulls printable strings from
/// AndroidManifest.xml, classes*.dex, assets/** and strings.xml, filters SDK /
/// analytics noise, and ranks real game / payment / wallet endpoints.
class LocalApkExtraction {
  final List<String> urls;
  final List<String> hosts;
  final List<String> origins;
  final List<String> endpoints;
  final String transactionUrl;
  final String balanceUrl;
  final String loginUrl;
  final int elapsedMs;
  final int scannedEntries;

  const LocalApkExtraction({
    required this.urls,
    required this.hosts,
    required this.origins,
    required this.endpoints,
    required this.transactionUrl,
    required this.balanceUrl,
    required this.loginUrl,
    required this.elapsedMs,
    required this.scannedEntries,
  });

  bool get hasUrls => urls.isNotEmpty;

  static const empty = LocalApkExtraction(
    urls: [],
    hosts: [],
    origins: [],
    endpoints: [],
    transactionUrl: '',
    balanceUrl: '',
    loginUrl: '',
    elapsedMs: 0,
    scannedEntries: 0,
  );

  Map<String, dynamic> toJson() => {
        'urls': urls,
        'hosts': hosts,
        'origins': origins,
        'endpoints': endpoints,
        'suggested_transaction_url': transactionUrl,
        'suggested_balance_url': balanceUrl,
        'suggested_login_url': loginUrl,
        'elapsed_ms': elapsedMs,
        'scanned_entries': scannedEntries,
        'extractor': 'on-device-dart',
      };
}

class LocalApkExtractor {
  static const noiseSuffixes = [
    'adjust.net.in',
    'adjust.com',
    'adjust.io',
    'appsflyer.com',
    'branch.io',
    'onesignal.com',
    'umeng.com',
    'bugly.qq.com',
    'aliyuncs.com',
    'qcloud.com',
    'sentry.io',
    'crashlytics.com',
    'firebaseio.com',
    'googleapis.com',
    'gstatic.com',
    'google.com',
    'facebook.com',
    'cocos.com',
    'unity3d.com',
    'saxproject.org',
    'xmlpull.org',
    'apache.org',
    'w3.org',
    'android.com',
    'apple.com',
    'microsoft.com',
    'github.com',
    'cloudflare.com',
    'amazonaws.com',
    'openxmlformats.org',
    'xml.org',
    'doubleclick.net',
    'googletagmanager.com',
    'google-analytics.com',
    'openoffice.org',
    'oasis-open.org',
    'libreoffice.org',
    'mozilla.org',
    'w3c.org',
    'ietf.org',
    'iana.org',
    'ieee.org',
    'iso.org',
    'gnu.org',
    'linux.org',
    'python.org',
    'openjdk.org',
    'oracle.com',
    'sun.com',
    'jetbrains.com',
    'gradle.org',
    'maven.org',
    'npmjs.com',
    'reactjs.org',
    'vuejs.org',
    'flutter.dev',
    'dart.dev',
    'sqlite.org',
    'openssl.org',
    'curl.se',
    'eligrey.com',
    'adjust.cn',
    'adjust.world',
    'crbug.com',
    'chromium.org',
    'whatwg.org',
    'heycam.github.io',
    'github.io',
    'googlesource.com',
    'jsdelivr.net',
    'unpkg.com',
    'cdnjs.cloudflare.com',
  ];

  static const _assetExtensions = {
    '.js', '.json', '.jsc', '.lua', '.plist', '.xml', '.txt', '.config',
    '.dat', '.bin', '.csv', '.yaml', '.yml', '.html', '.properties',
  };

  static const _mutationHints = [
    'recharge', 'deposit', 'createorder', 'create-order', 'order', 'claim',
    'bonus', 'withdraw', 'payout', 'bet', 'spin', 'credit', 'pay',
  ];
  static const _balanceHints = ['balance', 'userinfo', 'user-info', 'profile', 'wallet'];
  static const _authHints = ['login', 'auth', 'signin', 'sign-in', 'token', 'otp'];

  static final _urlRegex =
      RegExp(r'https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%\-]{4,300}');

  static const _ignoreExtensions = [
    '.dtd', '.xsd', '.xsl', '.xslt', '.svg', '.ttf', '.otf', '.png', '.jpg',
    '.jpeg', '.gif', '.webp', '.mp3', '.ogg', '.ico', '.woff', '.woff2',
  ];
  static const _ignorePathParts = ['/licenses/', '/schemas/', '/tr/', '/xml/', '/schema/'];

  static bool _ignoreUrl(String url) {
    final low = url.toLowerCase();
    final pathOnly = low.split('?').first;
    if (_ignoreExtensions.any((ext) => pathOnly.endsWith(ext))) return true;
    return _ignorePathParts.any((part) => low.contains(part));
  }

  static bool isNoiseHost(String host) {
    final h = host.toLowerCase().trim();
    if (h.isEmpty) return true;
    return noiseSuffixes.any((noise) => h == noise || h.endsWith('.$noise'));
  }

  static bool _isLocalHost(String host) {
    final h = host.toLowerCase();
    if (h == 'localhost' || h == '127.0.0.1' || h == '10.0.2.2') return true;
    if (h.startsWith('192.168.') || h.startsWith('10.')) return true;
    return RegExp(r'^172\.(1[6-9]|2\d|3[01])\.').hasMatch(h);
  }

  static String _normalizeUrl(String raw) {
    var text = raw.trim();
    text = text.replaceAll(RegExp(r'[),.;"\x27]+$'), '');
    if (!text.startsWith('http://') && !text.startsWith('https://')) {
      text = 'https://$text';
    }
    if (text.startsWith('http://')) {
      final uri = Uri.tryParse(text);
      if (uri != null && uri.host.isNotEmpty && !_isLocalHost(uri.host)) {
        text = 'https://${text.substring(7)}';
      }
    }
    return text;
  }

  static int _rankUrl(String url) {
    final low = url.toLowerCase();
    if (_mutationHints.any(low.contains)) return 0;
    if (_balanceHints.any(low.contains)) return 1;
    if (_authHints.any(low.contains)) return 2;
    if (low.contains('/api/') || low.contains('/v1/') || low.contains('/v2/')) return 3;
    if (low.contains('/user') || low.contains('/profile')) return 4;
    return 5;
  }

  static bool _looksRelevant(String name) {
    final n = name.toLowerCase();
    if (n == 'androidmanifest.xml') return true;
    if (n.endsWith('.dex')) return true;
    if (n.endsWith('/values/strings.xml') || n == 'res/values/strings.xml') return true;
    if (n.startsWith('lib/') && n.endsWith('.so')) return true;
    if (n.startsWith('assets/')) {
      return _assetExtensions.any((ext) => n.endsWith(ext));
    }
    return false;
  }

  static String _stringsFrom(List<int> data, String name) {
    final n = name.toLowerCase();
    final isTextAsset = n.endsWith('.js') ||
        n.endsWith('.json') ||
        n.endsWith('.xml') ||
        n.endsWith('.txt') ||
        n.endsWith('.html') ||
        n.endsWith('.csv') ||
        n.endsWith('.yaml') ||
        n.endsWith('.yml') ||
        n.endsWith('.plist') ||
        n.endsWith('.properties');
    if (isTextAsset) {
      return utf8.decode(data, allowMalformed: true);
    }

    final sb = StringBuffer();
    var start = -1;
    for (var i = 0; i < data.length; i++) {
      final b = data[i];
      if (b >= 32 && b < 127) {
        if (start < 0) start = i;
      } else {
        if (start >= 0 && i - start >= 5) {
          sb.write(latin1.decode(data.sublist(start, i)));
          sb.write('\n');
        }
        start = -1;
      }
    }
    // AndroidManifest.xml stores strings as UTF-16LE - pull the ASCII halves.
    if (n == 'androidmanifest.xml') {
      final u16 = StringBuffer();
      for (var i = 0; i + 1 < data.length; i += 2) {
        final lo = data[i];
        final hi = data[i + 1];
        if (hi == 0 && lo >= 32 && lo < 127) {
          u16.writeCharCode(lo);
        } else if (hi == 0) {
          u16.write('\n');
        }
      }
      sb.write('\n');
      sb.write(u16.toString());
    }
    return sb.toString();
  }

  static Future<LocalApkExtraction> extract(
    Uint8List bytes, {
    String filename = '',
  }) async {
    final watch = Stopwatch()..start();
    final found = <String>{};
    var scanned = 0;
    var processedBytes = 0;
    const maxProcessedBytes = 44 * 1024 * 1024;
    const maxEntryBytes = 8 * 1024 * 1024;
    const maxNativeEntryBytes = 24 * 1024 * 1024;

    Archive archive;
    try {
      archive = ZipDecoder().decodeBytes(bytes, verify: false);
    } catch (_) {
      return LocalApkExtraction.empty;
    }

    for (final file in archive.files) {
      if (!file.isFile || !_looksRelevant(file.name)) continue;
      final isNative = file.name.toLowerCase().endsWith('.so');
      if (file.size > (isNative ? maxNativeEntryBytes : maxEntryBytes)) continue;
      if (processedBytes > maxProcessedBytes) break;
      List<int>? data;
      try {
        final content = file.content;
        if (content is List<int>) data = content;
      } catch (_) {
        continue;
      }
      if (data == null || data.isEmpty) continue;
      processedBytes += data.length;
      scanned++;
      final text = _stringsFrom(data, file.name);
      for (final match in _urlRegex.allMatches(text)) {
        final url = _normalizeUrl(match.group(0) ?? '');
        if (url.isEmpty) continue;
        final host = Uri.tryParse(url)?.host ?? '';
        if (host.isEmpty || isNoiseHost(host) || _ignoreUrl(url)) continue;
        found.add(url);
        if (found.length >= 400) break;
      }
      if (found.length >= 400) break;
    }

    final urls = found.toList()
      ..sort((a, b) {
        final rank = _rankUrl(a).compareTo(_rankUrl(b));
        return rank != 0 ? rank : a.length.compareTo(b.length);
      });

    final hostSet = <String>{};
    for (final url in urls) {
      final host = Uri.tryParse(url)?.host ?? '';
      if (host.isNotEmpty) hostSet.add(host);
    }
    final hosts = hostSet.toList()..sort();

    final origins = <String>[];
    for (final url in urls) {
      final uri = Uri.tryParse(url);
      if (uri == null || uri.host.isEmpty) continue;
      final origin =
          '${uri.scheme}://${uri.host}${uri.hasPort ? ':${uri.port}' : ''}';
      if (!origins.contains(origin)) origins.add(origin);
      if (origins.length >= 12) break;
    }

    final endpoints = urls.take(60).toList();
    String pick(List<String> hints) {
      for (final hint in hints) {
        for (final url in urls) {
          if (url.toLowerCase().contains(hint)) return url;
        }
      }
      return '';
    }

    final transactionUrl = pick(_mutationHints);
    final balanceUrl = pick(_balanceHints);
    final loginOrigin = origins.isNotEmpty ? origins.first : '';
    final loginUrl = loginOrigin.isEmpty ? '' : '$loginOrigin/';

    watch.stop();
    return LocalApkExtraction(
      urls: urls,
      hosts: hosts,
      origins: origins,
      endpoints: endpoints,
      transactionUrl: transactionUrl.isNotEmpty
          ? transactionUrl
          : (endpoints.isNotEmpty ? endpoints.first : ''),
      balanceUrl: balanceUrl,
      loginUrl: loginUrl,
      elapsedMs: watch.elapsedMilliseconds,
      scannedEntries: scanned,
    );
  }
}
