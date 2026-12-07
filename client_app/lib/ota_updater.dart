import 'dart:convert';
import 'dart:io';
import 'package:dio/dio.dart';
import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;
import 'package:open_filex/open_filex.dart';
import 'package:package_info_plus/package_info_plus.dart';
import 'package:path_provider/path_provider.dart';

import 'theme.dart';

class OtaState {
  final String currentVersion;
  final String latestVersion;
  final String apkUrl;
  final String releaseNotes;
  final bool updateAvailable;
  final List<dynamic> dynamicRules;
  final String syncedAt;

  const OtaState({
    this.currentVersion = '3.1.0',
    this.latestVersion = '3.1.0',
    this.apkUrl = '',
    this.releaseNotes = '',
    this.updateAvailable = false,
    this.dynamicRules = const [],
    this.syncedAt = '',
  });
}

int compareSemver(String a, String b) {
  List<int> parse(String s) => s
      .replaceAll(RegExp(r'[^0-9.]'), '')
      .split('.')
      .where((e) => e.isNotEmpty)
      .map((e) => int.tryParse(e) ?? 0)
      .toList();
  final pa = parse(a);
  final pb = parse(b);
  for (int i = 0; i < 3; i++) {
    final va = i < pa.length ? pa[i] : 0;
    final vb = i < pb.length ? pb[i] : 0;
    if (va != vb) return va.compareTo(vb);
  }
  return 0;
}

class OtaUpdaterService {
  static Future<OtaState> syncAndCheck({
    required String apiBase,
    required bool isAdminApp,
  }) async {
    String curVer = '3.1.0';
    try {
      final info = await PackageInfo.fromPlatform();
      if (info.version.isNotEmpty) curVer = info.version;
    } catch (_) {}

    List<dynamic> rules = [];
    String syncedAt = '';

    // 1. Read cached live config first for instant startup
    try {
      final dir = await getApplicationDocumentsDirectory();
      final cacheFile = File("${dir.path}/kavach_live_config.json");
      if (await cacheFile.exists()) {
        final cached = jsonDecode(await cacheFile.readAsString());
        rules = (cached["dynamic_rules"] as List<dynamic>?) ?? [];
        syncedAt = (cached["synced_at"] ?? "").toString();
      }
    } catch (_) {}

    // 2. Sync live config from backend
    try {
      final cfgRes = await http
          .get(Uri.parse("$apiBase/api/app/live-config"))
          .timeout(const Duration(seconds: 8));
      if (cfgRes.statusCode == 200) {
        final cfg = jsonDecode(cfgRes.body) as Map<String, dynamic>;
        rules = (cfg["dynamic_rules"] as List<dynamic>?) ?? rules;
        syncedAt = (cfg["synced_at"] ?? "").toString();
        final dir = await getApplicationDocumentsDirectory();
        await File("${dir.path}/kavach_live_config.json")
            .writeAsString(cfgRes.body);
      }
    } catch (_) {}

    // 3. Check latest GitHub release APK
    String latestVer = curVer;
    String apkUrl = '';
    String notes = '';
    try {
      final relRes = await http
          .get(Uri.parse("$apiBase/api/app/latest-release"))
          .timeout(const Duration(seconds: 8));
      if (relRes.statusCode == 200) {
        final rel = jsonDecode(relRes.body) as Map<String, dynamic>;
        latestVer = (rel["latest_version"] ?? curVer).toString();
        apkUrl = (isAdminApp
                ? (rel["admin_apk_url"] ?? "")
                : (rel["client_apk_url"] ?? ""))
            .toString();
        notes = (rel["release_notes"] ?? "").toString();
      }
    } catch (_) {}

    final hasUpdate =
        compareSemver(latestVer, curVer) > 0 && apkUrl.isNotEmpty;

    return OtaState(
      currentVersion: curVer,
      latestVersion: latestVer,
      apkUrl: apkUrl,
      releaseNotes: notes,
      updateAvailable: hasUpdate,
      dynamicRules: rules,
      syncedAt: syncedAt,
    );
  }
}

class OtaUpdateBanner extends StatefulWidget {
  final OtaState ota;
  final VoidCallback? onManualCheck;

  const OtaUpdateBanner({
    super.key,
    required this.ota,
    this.onManualCheck,
  });

  @override
  State<OtaUpdateBanner> createState() => _OtaUpdateBannerState();
}

class _OtaUpdateBannerState extends State<OtaUpdateBanner> {
  bool downloading = false;
  double progress = 0.0;
  String? statusText;

  Future<void> _downloadAndInstall() async {
    if (widget.ota.apkUrl.isEmpty) return;
    setState(() {
      downloading = true;
      progress = 0.0;
      statusText = "Downloading APK update...";
    });
    try {
      final dir = await getApplicationDocumentsDirectory();
      final savePath = "${dir.path}/kavachscan_ota_update.apk";
      await Dio().download(
        widget.ota.apkUrl,
        savePath,
        onReceiveProgress: (received, total) {
          if (total > 0 && mounted) {
            setState(() => progress = received / total);
          }
        },
      );
      if (mounted) {
        setState(() => statusText = "Launching Android Installer...");
      }
      await OpenFilex.open(
        savePath,
        type: 'application/vnd.android.package-archive',
      );
    } catch (e) {
      if (mounted) {
        setState(() => statusText = "Update download failed: $e");
      }
    } finally {
      if (mounted) setState(() => downloading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    if (!widget.ota.updateAvailable && statusText == null) {
      return const SizedBox.shrink();
    }
    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: FrostedGlassCard(
        padding: const EdgeInsets.all(14),
        borderColor: kElectricEmerald,
        bottomGlowColor: kElectricEmerald.withOpacity(0.28),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                const Icon(Icons.system_update_rounded,
                    color: kElectricEmerald, size: 22),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    "🚀 Update Available — Install Now (v${widget.ota.latestVersion})",
                    style: const TextStyle(
                      fontWeight: FontWeight.w800,
                      fontSize: 13.5,
                      color: kElectricEmerald,
                    ),
                  ),
                ),
                Text(
                  "Current v${widget.ota.currentVersion}",
                  style: const TextStyle(fontSize: 10.5, color: Colors.white60),
                ),
              ],
            ),
            if (widget.ota.releaseNotes.isNotEmpty) ...[
              const SizedBox(height: 4),
              Text(
                widget.ota.releaseNotes,
                maxLines: 2,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(fontSize: 11.5, color: Colors.white70),
              ),
            ],
            if (downloading) ...[
              const SizedBox(height: 8),
              ClipRRect(
                borderRadius: BorderRadius.circular(8),
                child: LinearProgressIndicator(
                  value: progress,
                  minHeight: 7,
                  backgroundColor: Colors.white12,
                  color: kCyberCyan,
                ),
              ),
              const SizedBox(height: 4),
              Text(
                "${(progress * 100).round()}% • ${statusText ?? ''}",
                style: const TextStyle(fontSize: 11, color: kCyberCyan),
              ),
            ] else ...[
              const SizedBox(height: 8),
              SizedBox(
                width: double.infinity,
                child: FilledButton.icon(
                  style: FilledButton.styleFrom(
                    backgroundColor: kElectricEmerald,
                    foregroundColor: Colors.black,
                  ),
                  onPressed: _downloadAndInstall,
                  icon: const Icon(Icons.download_for_offline_rounded, size: 18),
                  label: const Text(
                    "Update Available — Install Now",
                    style: TextStyle(fontWeight: FontWeight.w800),
                  ),
                ),
              ),
            ],
            if (!downloading && statusText != null) ...[
              const SizedBox(height: 4),
              Text(statusText!,
                  style: const TextStyle(fontSize: 11, color: kCyberCyan)),
            ],
          ],
        ),
      ),
    );
  }
}
