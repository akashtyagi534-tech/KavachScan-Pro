import 'dart:convert';
import 'dart:io';
import 'dart:ui' show ImageFilter;
import 'package:dio/dio.dart';
import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;
import 'package:open_filex/open_filex.dart';
import 'package:package_info_plus/package_info_plus.dart';
import 'package:path_provider/path_provider.dart';

class AdminOtaState {
  final String currentVersion;
  final String latestVersion;
  final String apkUrl;
  final String releaseNotes;
  final bool updateAvailable;
  final int dynamicRulesCount;

  const AdminOtaState({
    this.currentVersion = '3.8.0',
    this.latestVersion = '3.8.0',
    this.apkUrl = '',
    this.releaseNotes = '',
    this.updateAvailable = false,
    this.dynamicRulesCount = 0,
  });
}

int _compareAdminSemver(String a, String b) {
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

class AdminOtaService {
  static Future<AdminOtaState> syncAndCheck(String apiBase) async {
    String curVer = '3.1.0';
    try {
      final info = await PackageInfo.fromPlatform();
      if (info.version.isNotEmpty) curVer = info.version;
    } catch (_) {}

    int rulesCount = 0;
    try {
      final cfgRes = await http
          .get(Uri.parse("$apiBase/api/app/live-config"))
          .timeout(const Duration(seconds: 8));
      if (cfgRes.statusCode == 200) {
        final cfg = jsonDecode(cfgRes.body) as Map<String, dynamic>;
        rulesCount = ((cfg["dynamic_rules"] as List<dynamic>?) ?? []).length;
        final dir = await getApplicationDocumentsDirectory();
        await File("${dir.path}/kavach_admin_live_config.json")
            .writeAsString(cfgRes.body);
      }
    } catch (_) {}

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
        apkUrl = (rel["admin_apk_url"] ?? "").toString();
        notes = (rel["release_notes"] ?? "").toString();
      }
    } catch (_) {}

    return AdminOtaState(
      currentVersion: curVer,
      latestVersion: latestVer,
      apkUrl: apkUrl,
      releaseNotes: notes,
      updateAvailable:
          _compareAdminSemver(latestVer, curVer) > 0 && apkUrl.isNotEmpty,
      dynamicRulesCount: rulesCount,
    );
  }
}

class AdminOtaBanner extends StatefulWidget {
  final AdminOtaState ota;
  const AdminOtaBanner({super.key, required this.ota});

  @override
  State<AdminOtaBanner> createState() => _AdminOtaBannerState();
}

class _AdminOtaBannerState extends State<AdminOtaBanner> {
  bool downloading = false;
  double progress = 0.0;
  String? statusText;

  Future<void> _installUpdate() async {
    if (widget.ota.apkUrl.isEmpty) return;
    setState(() {
      downloading = true;
      progress = 0.0;
      statusText = "Downloading Admin APK...";
    });
    try {
      final dir = await getApplicationDocumentsDirectory();
      final savePath = "${dir.path}/kavachscan_admin_ota.apk";
      await Dio().download(
        widget.ota.apkUrl,
        savePath,
        onReceiveProgress: (r, t) {
          if (t > 0 && mounted) setState(() => progress = r / t);
        },
      );
      if (mounted) setState(() => statusText = "Launching Installer...");
      await OpenFilex.open(
        savePath,
        type: 'application/vnd.android.package-archive',
      );
    } catch (e) {
      if (mounted) setState(() => statusText = "Download error: $e");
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
      padding: const EdgeInsets.fromLTRB(14, 10, 14, 4),
      child: ClipRRect(
        borderRadius: BorderRadius.circular(18),
        child: BackdropFilter(
          filter: ImageFilter.blur(sigmaX: 12, sigmaY: 12),
          child: Container(
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              borderRadius: BorderRadius.circular(18),
              color: const Color(0x2800F5A0),
              border: Border.all(color: const Color(0xFF00F5A0)),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  "🚀 Update Available — Install Now (v${widget.ota.latestVersion}) — Current v${widget.ota.currentVersion}",
                  style: const TextStyle(
                    fontWeight: FontWeight.w800,
                    fontSize: 12.5,
                    color: Color(0xFF00F5A0),
                  ),
                ),
                const SizedBox(height: 6),
                if (downloading) ...[
                  LinearProgressIndicator(
                    value: progress,
                    color: const Color(0xFF00D9F5),
                  ),
                  const SizedBox(height: 4),
                  Text("${(progress * 100).round()}% • ${statusText ?? ''}",
                      style: const TextStyle(fontSize: 11)),
                ] else
                  SizedBox(
                    width: double.infinity,
                    child: FilledButton(
                      style: FilledButton.styleFrom(
                        backgroundColor: const Color(0xFF00F5A0),
                        foregroundColor: Colors.black,
                      ),
                      onPressed: _installUpdate,
                      child: const Text(
                        "Update Available — Install Now",
                        style: TextStyle(fontWeight: FontWeight.w800),
                      ),
                    ),
                  ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
