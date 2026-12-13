import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;
import 'package:open_filex/open_filex.dart';
import 'package:path_provider/path_provider.dart';

import 'theme.dart';

/// v4.5.0 One-Click Deep Audit Agent screen.
///
/// Sends any authorized website (or uploaded APK/OBB/ZIP) to the backend agent,
/// then shows the AI-brained summary and the masked exposed-keys count.
/// Purely additive: no existing screen or state is modified.
class OneClickDeepAgentScreen extends StatefulWidget {
  final String apiBase;
  final String initialTarget;
  final bool isHindi;

  const OneClickDeepAgentScreen({
    super.key,
    required this.apiBase,
    this.initialTarget = '',
    this.isHindi = true,
  });

  @override
  State<OneClickDeepAgentScreen> createState() =>
      _OneClickDeepAgentScreenState();
}

class _OneClickDeepAgentScreenState extends State<OneClickDeepAgentScreen> {
  final targetCtrl = TextEditingController();
  bool scanning = false;
  String? errorMsg;
  Map<String, dynamic>? report;

  // v4.6.0 additions
  bool pdfLoading = false;
  bool patchLoading = false;
  bool watchtowerAdded = false;
  Map<String, dynamic>? healPatch;

  @override
  void initState() {
    super.initState();
    targetCtrl.text = widget.initialTarget;
  }

  @override
  void dispose() {
    targetCtrl.dispose();
    super.dispose();
  }

  Map<String, dynamic> _userPayload() => {
        "user_name": "Kavach Auditor",
        "user_mobile": "9876543210",
        "user_email": "user@kavachscan.pro",
        "authorized": true,
      };

  Future<void> scanWebsite() async {
    final target = targetCtrl.text.trim();
    if (target.isEmpty) {
      setState(() => errorMsg =
          widget.isHindi ? 'Website URL daalein' : 'Enter a website URL');
      return;
    }
    FocusScope.of(context).unfocus();
    setState(() {
      scanning = true;
      errorMsg = null;
      report = null;
    });
    try {
      final body = <String, dynamic>{
        "target": target,
        ..._userPayload(),
      };
      final res = await http
          .post(
            Uri.parse('${widget.apiBase}/api/scan/one-click-deep'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode(body),
          )
          .timeout(const Duration(seconds: 180));
      final data = jsonDecode(res.body) as Map<String, dynamic>;
      if (res.statusCode >= 400) {
        throw Exception(data['detail'] ?? 'HTTP ${res.statusCode}');
      }
      if (!mounted) return;
      setState(() => report = data);
    } catch (e) {
      if (!mounted) return;
      setState(() => errorMsg = e.toString().replaceAll('Exception: ', ''));
    } finally {
      if (mounted) setState(() => scanning = false);
    }
  }

  Future<void> scanFile() async {
    final picked = await FilePicker.platform.pickFiles(
      type: FileType.custom,
      allowedExtensions: ['apk', 'obb', 'zip', 'aab'],
      withData: true,
    );
    if (picked == null || picked.files.isEmpty) return;
    final pickedFile = picked.files.first;
    Uint8List? bytes = pickedFile.bytes;
    if (bytes == null) {
      if (pickedFile.path == null) return;
      bytes = await PlatformFileReader.read(pickedFile.path!);
    }

    setState(() {
      scanning = true;
      errorMsg = null;
      report = null;
      targetCtrl.text = pickedFile.name;
    });
    try {
      final req = http.MultipartRequest(
        'POST',
        Uri.parse('${widget.apiBase}/api/scan/one-click-deep-file'),
      );
      _userPayload().forEach((k, v) => req.fields[k] = '$v');
      req.files.add(http.MultipartFile.fromBytes(
        'file',
        bytes,
        filename: pickedFile.name,
      ));
      final streamed = await req.send().timeout(const Duration(seconds: 240));
      final res = await http.Response.fromStream(streamed);
      final data = jsonDecode(res.body) as Map<String, dynamic>;
      if (res.statusCode >= 400) {
        throw Exception(data['detail'] ?? 'HTTP ${res.statusCode}');
      }
      if (!mounted) return;
      setState(() => report = data);
    } catch (e) {
      if (!mounted) return;
      setState(() => errorMsg = e.toString().replaceAll('Exception: ', ''));
    } finally {
      if (mounted) setState(() => scanning = false);
    }
  }

  /// POST /api/scan/auto-heal — fetch copy-paste fixes for one finding.
  Future<void> fetchHealPatch(Map<String, dynamic> finding) async {
    setState(() {
      patchLoading = true;
      healPatch = null;
    });
    try {
      final res = await http
          .post(
            Uri.parse('${widget.apiBase}/api/scan/auto-heal'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'title': finding['title_en'] ?? finding['title'] ?? '',
              'category': finding['category'] ?? '',
              'exact_location': finding['exact_location'] ?? '',
              'extracted_evidence': finding['masked_preview'] ?? finding['extracted_evidence'] ?? '',
            }),
          )
          .timeout(const Duration(seconds: 90));
      final data = jsonDecode(res.body) as Map<String, dynamic>;
      if (res.statusCode >= 400) {
        throw Exception(data['detail'] ?? 'HTTP ${res.statusCode}');
      }
      final patch = data['patch'];
      if (!mounted) return;
      setState(() => healPatch = patch is Map<String, dynamic> ? patch : <String, dynamic>{});
    } catch (e) {
      if (!mounted) return;
      setState(() => errorMsg = e.toString().replaceAll('Exception: ', ''));
    } finally {
      if (mounted) setState(() => patchLoading = false);
    }
  }

  /// GET /api/report/pdf/{scan_id} — save and open the boardroom PDF.
  Future<void> downloadPdf() async {
    final scanId = report?['scan_id'];
    if (scanId == null) {
      setState(() => errorMsg = 'Scan ID available nahi hai');
      return;
    }
    setState(() => pdfLoading = true);
    try {
      final res = await http
          .get(Uri.parse('${widget.apiBase}/api/report/pdf/$scanId'))
          .timeout(const Duration(seconds: 90));
      if (res.statusCode >= 400) {
        throw Exception('PDF HTTP ${res.statusCode}');
      }
      final dir = await getApplicationDocumentsDirectory();
      final path = '${dir.path}/kavachscan-report-$scanId.pdf';
      await File(path).writeAsBytes(res.bodyBytes);
      await OpenFilex.open(path);
    } catch (e) {
      if (!mounted) return;
      setState(() => errorMsg = e.toString().replaceAll('Exception: ', ''));
    } finally {
      if (mounted) setState(() => pdfLoading = false);
    }
  }

  /// POST /api/watchtower/add — 24/7 monitoring for this target.
  Future<void> addToWatchtower() async {
    final target = report?['target_name'] ?? targetCtrl.text.trim();
    if (target.toString().isEmpty) return;
    try {
      final res = await http
          .post(
            Uri.parse('${widget.apiBase}/api/watchtower/add'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'target_url': target.toString(),
              'user_mobile': '9876543210',
              'interval_hours': 24,
            }),
          )
          .timeout(const Duration(seconds: 60));
      if (res.statusCode >= 400) {
        throw Exception('Watchtower HTTP ${res.statusCode}');
      }
      if (!mounted) return;
      setState(() => watchtowerAdded = true);
    } catch (e) {
      if (!mounted) return;
      setState(() => errorMsg = e.toString().replaceAll('Exception: ', ''));
    }
  }

  void _copy(String label, String value) {
    Clipboard.setData(ClipboardData(text: value));
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text('$label copied')),
    );
  }

  List<dynamic> _list(String key) {
    final v = report?[key];
    return v is List ? v : const [];
  }

  Map<String, dynamic> _ai() {
    final v = report?['ai_summary'];
    return v is Map<String, dynamic> ? v : <String, dynamic>{};
  }

  @override
  Widget build(BuildContext context) {
    final ai = _ai();
    final exposed = _list('exposed_keys');

    return Scaffold(
      backgroundColor: kObsidianBg,
      appBar: AppBar(
        title: const Text('One-Click Deep AI Agent'),
        backgroundColor: kMidnightNavy,
        iconTheme: const IconThemeData(color: kElectricEmerald),
      ),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              widget.isHindi
                  ? 'Website ya APK do — agent andar jake sab check karega.'
                  : 'Give a website or APK — the agent crawls inside and checks everything.',
              style: const TextStyle(color: Colors.white70, fontSize: 13),
            ),
            const SizedBox(height: 12),
            TextField(
              controller: targetCtrl,
              style: const TextStyle(color: Colors.white),
              decoration: InputDecoration(
                labelText: widget.isHindi ? 'Website / GitHub URL' : 'Website / GitHub URL',
                hintText: 'https://example.com',
                labelStyle: const TextStyle(color: kElectricEmerald),
                enabledBorder: const OutlineInputBorder(
                  borderSide: BorderSide(color: kGlassBorder),
                ),
                focusedBorder: const OutlineInputBorder(
                  borderSide: BorderSide(color: kElectricEmerald),
                ),
              ),
            ),
            const SizedBox(height: 12),
            Row(
              children: [
                Expanded(
                  child: ElevatedButton.icon(
                    onPressed: scanning ? null : scanWebsite,
                    icon: const Icon(Icons.psychology_alt_rounded),
                    label: Text(scanning
                        ? (widget.isHindi ? 'Scan chal raha hai...' : 'Scanning...')
                        : (widget.isHindi ? 'AI Deep Scan' : 'AI Deep Scan')),
                    style: ElevatedButton.styleFrom(
                      backgroundColor: kElectricEmerald,
                      foregroundColor: kObsidianBg,
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: OutlinedButton.icon(
                    onPressed: scanning ? null : scanFile,
                    icon: const Icon(Icons.upload_file_rounded),
                    label: Text(widget.isHindi ? 'APK/OBB Upload' : 'APK/OBB Upload'),
                    style: OutlinedButton.styleFrom(
                      foregroundColor: kCyberCyan,
                      side: const BorderSide(color: kCyberCyan),
                    ),
                  ),
                ),
              ],
            ),
            if (errorMsg != null) ...[
              const SizedBox(height: 10),
              Text(errorMsg!,
                  style: const TextStyle(color: kAlertCrimson, fontSize: 12)),
            ],
            if (report != null) ...[
              const SizedBox(height: 18),
              _card(
                title: widget.isHindi ? 'AI Summary' : 'AI Summary',
                accent: kCyberCyan,
                children: [
                  Text(
                    '${ai['headline_hi'] ?? ''}',
                    style: const TextStyle(
                        color: Colors.white, fontWeight: FontWeight.w800, fontSize: 15),
                  ),
                  const SizedBox(height: 6),
                  Text(
                    '${widget.isHindi ? (ai['summary_hi'] ?? ai['summary_en'] ?? '') : (ai['summary_en'] ?? ai['summary_hi'] ?? '')}',
                    style: const TextStyle(color: Colors.white70, fontSize: 12.5),
                  ),
                  const SizedBox(height: 6),
                  Text(
                    'Engine: ${ai['engine'] ?? '-'}',
                    style: const TextStyle(color: kElectricEmerald, fontSize: 11),
                  ),
                ],
              ),
              const SizedBox(height: 12),
              _card(
                title: widget.isHindi
                    ? 'Exposed Keys (masked)'
                    : 'Exposed Keys (masked)',
                accent: kAlertCrimson,
                children: [
                  Text(
                    '${report?['exposed_keys_count'] ?? exposed.length}',
                    style: const TextStyle(
                        color: kAlertCrimson, fontSize: 28, fontWeight: FontWeight.w900),
                  ),
                  ...exposed.take(8).map((e) {
                    final m = e is Map ? e : <String, dynamic>{};
                    return Padding(
                      padding: const EdgeInsets.symmetric(vertical: 3),
                      child: Text(
                        '• ${m['secret_type'] ?? '-'}  ${m['masked_preview'] ?? ''}',
                        style: const TextStyle(color: Colors.white70, fontSize: 11.5),
                      ),
                    );
                  }),
                  if (exposed.isEmpty)
                    Text(widget.isHindi
                        ? 'Koi key expose nahi mili.'
                        : 'No exposed keys detected.',
                        style: const TextStyle(color: kElectricEmerald, fontSize: 12)),
                ],
              ),
              const SizedBox(height: 12),
              _card(
                title: widget.isHindi ? 'Top Priorities' : 'Top Priorities',
                accent: kAlertOrange,
                children: _list('findings').take(5).map((f) {
                  final m = f is Map<String, dynamic> ? f : <String, dynamic>{};
                  return Row(
                    children: [
                      Expanded(
                        child: Text(
                          '${m['severity'] ?? ''} • ${m['title_en'] ?? ''}',
                          style: const TextStyle(color: Colors.white70, fontSize: 12),
                        ),
                      ),
                      IconButton(
                        icon: const Icon(Icons.build_circle_rounded,
                            size: 18, color: kElectricEmerald),
                        tooltip: 'Auto-Heal Patch',
                        onPressed: patchLoading ? null : () => fetchHealPatch(m),
                      ),
                    ],
                  );
                }).toList(),
              ),
              const SizedBox(height: 12),
              Text(
                'Score: ${report?['security_score'] ?? '--'}/100  •  Findings: ${_list('findings').length}',
                style: const TextStyle(color: kElectricEmerald, fontSize: 13),
              ),
              const SizedBox(height: 10),
              Row(
                children: [
                  Expanded(
                    child: ElevatedButton.icon(
                      onPressed: pdfLoading ? null : downloadPdf,
                      icon: const Icon(Icons.picture_as_pdf_rounded, size: 16),
                      label: Text(pdfLoading ? 'PDF ban raha...' : 'Download Executive PDF'),
                      style: ElevatedButton.styleFrom(
                        backgroundColor: kElectricEmerald,
                        foregroundColor: kObsidianBg,
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: OutlinedButton.icon(
                      onPressed: watchtowerAdded ? null : addToWatchtower,
                      icon: Icon(watchtowerAdded ? Icons.verified_rounded : Icons.sensors_rounded,
                          size: 16),
                      label: Text(watchtowerAdded ? '24/7 Watch ON' : '24/7 Watchtower'),
                      style: OutlinedButton.styleFrom(
                        foregroundColor: watchtowerAdded ? kElectricEmerald : kCyberCyan,
                        side: BorderSide(
                            color: watchtowerAdded ? kElectricEmerald : kCyberCyan),
                      ),
                    ),
                  ),
                ],
              ),
              if (patchLoading)
                const Padding(
                  padding: EdgeInsets.only(top: 10),
                  child: Text('AI patch ban raha hai...',
                      style: TextStyle(color: kCyberCyan, fontSize: 11)),
                ),
              if (healPatch != null)
                _card(
                  title: 'Auto-Heal Patch (${healPatch?['engine'] ?? 'offline'})',
                  accent: kElectricEmerald,
                  children: [
                    for (final entry in (healPatch ?? <String, dynamic>{}).entries)
                      if (entry.value is String && entry.key != 'note') ...[
                        Text(entry.key,
                            style: const TextStyle(
                                color: kCyberCyan,
                                fontSize: 11,
                                fontWeight: FontWeight.w800)),
                        SelectableText(
                          entry.value.toString(),
                          style: const TextStyle(
                              color: Colors.white70,
                              fontSize: 10.5,
                              fontFamily: 'monospace'),
                        ),
                        TextButton.icon(
                          onPressed: () => _copy(entry.key, entry.value.toString()),
                          icon: const Icon(Icons.copy_rounded, size: 13),
                          label: const Text('Copy'),
                        ),
                      ],
                    if ((healPatch?['env_sanitization'] is List))
                      ...(healPatch!['env_sanitization'] as List).map(
                        (s) => Text('- ${s.toString()}',
                            style: const TextStyle(
                                color: Colors.white70, fontSize: 10.5)),
                      ),
                  ],
                ),
            ],
          ],
        ),
      ),
    );
  }

  Widget _card({
    required String title,
    required Color accent,
    required List<Widget> children,
  }) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(16),
        color: kGlassSurface,
        border: Border.all(color: accent.withOpacity(0.6)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(title,
              style: TextStyle(
                  color: accent, fontWeight: FontWeight.w800, fontSize: 13)),
          const SizedBox(height: 8),
          ...children,
        ],
      ),
    );
  }
}

/// Tiny helper that reads a picked file path when bytes are not provided.
class PlatformFileReader {
  static Future<Uint8List> read(String path) async {
    final f = await File(path).readAsBytes();
    return Uint8List.fromList(f);
  }
}
