import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;
import 'package:open_filex/open_filex.dart';
import 'package:path_provider/path_provider.dart';

import 'theme.dart';

/// v4.8.0 — Authorized Test-ID Amount Tamper PoC (Rs.10 -> Rs.500).
///
/// Client-approved QA verifier: reads the test ID balance, sends ONE tampered
/// authenticated amount request, then reads the balance again and shows the
/// exact before/after diff. Every run requires an explicit authorization
/// checkbox and is written to the backend audit trail with a masked token.
class ApiTamperScreen extends StatefulWidget {
  final String apiBase;
  final bool isHindi;
  final String initialTargetUrl;

  const ApiTamperScreen({
    super.key,
    required this.apiBase,
    this.isHindi = true,
    this.initialTargetUrl = '',
  });

  @override
  State<ApiTamperScreen> createState() => _ApiTamperScreenState();
}

class _ApiTamperScreenState extends State<ApiTamperScreen> {
  final targetCtrl = TextEditingController();
  final balanceCtrl = TextEditingController();
  final tokenCtrl = TextEditingController();
  final originalCtrl = TextEditingController(text: '10');
  final tamperedCtrl = TextEditingController(text: '500');
  final payloadCtrl = TextEditingController();

  String method = 'POST';
  bool authorized = false;
  bool running = false;
  bool pdfLoading = false;
  String? errorMsg;
  Map<String, dynamic>? result;

  bool get hi => widget.isHindi;

  @override
  void initState() {
    super.initState();
    if (widget.initialTargetUrl.trim().isNotEmpty) {
      final raw = widget.initialTargetUrl.trim();
      targetCtrl.text = raw.startsWith('http') ? raw : 'https://$raw';
    }
  }

  @override
  void dispose() {
    targetCtrl.dispose();
    balanceCtrl.dispose();
    tokenCtrl.dispose();
    originalCtrl.dispose();
    tamperedCtrl.dispose();
    payloadCtrl.dispose();
    super.dispose();
  }

  void _applyPreset(String preset) {
    payloadCtrl.text = preset;
    setState(() {});
  }

  Future<void> _run() async {
    FocusScope.of(context).unfocus();
    if (targetCtrl.text.trim().isEmpty) {
      setState(() => errorMsg =
          hi ? 'Transaction / Add-Money endpoint URL daalein.' : 'Enter the transaction endpoint URL.');
      return;
    }
    if (!authorized) {
      setState(() => errorMsg = hi
          ? 'Pehle confirm karein ki yeh aapka authorized test ID hai.'
          : 'Please confirm this is your authorized test ID.');
      return;
    }
    double? original = double.tryParse(originalCtrl.text.trim());
    double? tampered = double.tryParse(tamperedCtrl.text.trim());
    if (original == null || tampered == null || original <= 0 || tampered <= 0) {
      setState(() => errorMsg = hi
          ? 'Original aur Tampered amount valid numbers hone chahiye.'
          : 'Original and tampered amounts must be valid numbers.');
      return;
    }

    Map<String, dynamic>? payload;
    final rawPayload = payloadCtrl.text.trim();
    if (rawPayload.isNotEmpty) {
      try {
        final decoded = jsonDecode(rawPayload);
        if (decoded is Map<String, dynamic>) {
          payload = decoded;
        } else {
          throw const FormatException('JSON object expected');
        }
      } catch (_) {
        setState(() => errorMsg = hi
            ? 'Custom JSON body valid JSON object nahi hai.'
            : 'Custom JSON body is not a valid JSON object.');
        return;
      }
    }

    setState(() {
      running = true;
      errorMsg = null;
      result = null;
    });
    try {
      final res = await http
          .post(
            Uri.parse('${widget.apiBase}/api/scan/test-account-tamper'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'target_url': targetCtrl.text.trim(),
              'balance_check_url': balanceCtrl.text.trim(),
              'method': method,
              'auth_token': tokenCtrl.text.trim(),
              'original_amount': original,
              'tampered_amount': tampered,
              'sample_payload': payload,
              'authorized_test_account': true,
            }),
          )
          .timeout(const Duration(seconds: 120));
      final decoded = jsonDecode(res.body);
      if (res.statusCode >= 400) {
        throw Exception((decoded is Map ? decoded['detail'] : null) ?? 'HTTP ${res.statusCode}');
      }
      if (!mounted) return;
      setState(() => result = decoded is Map<String, dynamic> ? decoded : null);
    } catch (e) {
      if (!mounted) return;
      setState(() => errorMsg = e.toString().replaceAll('Exception: ', ''));
    } finally {
      if (mounted) setState(() => running = false);
    }
  }

  Future<void> _downloadPdf() async {
    final scanId = result?['scan_id'];
    if (scanId == null) return;
    setState(() => pdfLoading = true);
    try {
      final res = await http
          .get(Uri.parse('${widget.apiBase}/api/report/pdf/$scanId'))
          .timeout(const Duration(seconds: 90));
      if (res.statusCode != 200) {
        throw Exception('PDF HTTP ${res.statusCode}');
      }
      final dir = await getTemporaryDirectory();
      final path = '${dir.path}/kavachscan-tamper-proof-$scanId.pdf';
      await File(path).writeAsBytes(res.bodyBytes);
      await OpenFilex.open(path);
    } catch (e) {
      if (!mounted) return;
      showKavachSnack(context, e.toString().replaceAll('Exception: ', ''), isError: true);
    } finally {
      if (mounted) setState(() => pdfLoading = false);
    }
  }

  void _copy(String label, String? value) {
    final text = (value ?? '').trim();
    if (text.isEmpty) return;
    Clipboard.setData(ClipboardData(text: text));
    showKavachSnack(context, hi ? '$label copy ho gaya' : '$label copied');
  }

  String _money(dynamic value) {
    if (value == null) return '--';
    final parsed = value is num ? value : num.tryParse(value.toString());
    if (parsed == null) return value.toString();
    return parsed is int || parsed == parsed.roundToDouble()
        ? '₹${parsed.toInt()}'
        : '₹${parsed.toStringAsFixed(2)}';
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: kObsidianBg,
      appBar: AppBar(
        backgroundColor: kMidnightNavy,
        foregroundColor: kElectricEmerald,
        title: Text(
          hi ? '💰 Test ID Amount Tamper PoC' : '💰 Test ID Amount Tamper PoC',
          style: const TextStyle(fontWeight: FontWeight.w800, fontSize: 16),
        ),
      ),
      body: ListView(
        padding: const EdgeInsets.fromLTRB(16, 16, 16, 40),
        children: [
          _introCard(),
          const SizedBox(height: 14),
          _inputCard(),
          const SizedBox(height: 14),
          SizedBox(
            width: double.infinity,
            height: 52,
            child: ElevatedButton.icon(
              onPressed: running ? null : _run,
              icon: running
                  ? const SizedBox(
                      width: 18,
                      height: 18,
                      child: CircularProgressIndicator(strokeWidth: 2, color: kObsidianBg),
                    )
                  : const Icon(Icons.bolt_rounded),
              label: Text(
                running
                    ? (hi ? 'Live verification chal rahi hai...' : 'Running live verification...')
                    : (hi
                        ? '⚡ Run ₹10 → ₹500 Live Verification'
                        : '⚡ Run ₹10 → ₹500 Live Verification'),
                style: const TextStyle(fontWeight: FontWeight.w900, fontSize: 15),
              ),
              style: ElevatedButton.styleFrom(
                backgroundColor: kAlertOrange,
                foregroundColor: kObsidianBg,
                shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14)),
              ),
            ),
          ),
          if (errorMsg != null) ...[
            const SizedBox(height: 12),
            Text(errorMsg!, style: const TextStyle(color: kAlertCrimson, fontSize: 12.5)),
          ],
          if (result != null) ...[
            const SizedBox(height: 18),
            _resultCard(),
          ],
        ],
      ),
    );
  }

  Widget _introCard() {
    return FrostedGlassCard(
      borderColor: kAlertOrange.withOpacity(0.6),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text(
            'Authorized Test-ID Amount Tamper Verifier',
            style: TextStyle(color: kAlertOrange, fontWeight: FontWeight.w900, fontSize: 15),
          ),
          const SizedBox(height: 6),
          Text(
            hi
                ? 'Client-approved TEST ID par before balance, ₹10 → ₹500 tampered request aur after balance ka exact proof. Sirf read-only control probes ke saath — koi real payment nahi.'
                : 'Exact before balance, ₹10 → ₹500 tampered request and after balance proof on a client-approved TEST ID. Read-only control probes only — no real payment.',
            style: const TextStyle(color: Colors.white70, fontSize: 12, height: 1.35),
          ),
        ],
      ),
    );
  }

  Widget _inputCard() {
    return FrostedGlassCard(
      borderColor: kElectricEmerald.withOpacity(0.5),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          _label(hi ? 'Transaction / Add-Money / Claim Endpoint URL' : 'Transaction / Add-Money / Claim Endpoint URL'),
          _field(targetCtrl, 'https://api.client.com/api/wallet/credit'),
          const SizedBox(height: 12),
          _label(hi ? 'Wallet / Balance Check URL (optional)' : 'Wallet / Balance Check URL (optional)'),
          _field(balanceCtrl, 'https://api.client.com/api/wallet/balance'),
          const SizedBox(height: 12),
          _label(hi ? 'Test ID Bearer Token / Cookie' : 'Test ID Bearer Token / Cookie'),
          _field(tokenCtrl, 'eyJhbGci...  /  session=abc123', obscure: true),
          const SizedBox(height: 12),
          _label('HTTP Method'),
          Wrap(
            spacing: 8,
            children: ['POST', 'PUT', 'PATCH']
                .map((m) => ChoiceChip(
                      label: Text(m, style: const TextStyle(fontSize: 12)),
                      selected: method == m,
                      selectedColor: kElectricEmerald,
                      backgroundColor: kGlassSurface,
                      labelStyle: TextStyle(
                        color: method == m ? kObsidianBg : Colors.white70,
                        fontWeight: FontWeight.w800,
                      ),
                      onSelected: (_) => setState(() => method = m),
                    ))
                .toList(),
          ),
          const SizedBox(height: 12),
          Row(
            children: [
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    _label(hi ? 'Original Amount (₹10)' : 'Original Amount (₹10)'),
                    _field(originalCtrl, '10', keyboard: TextInputType.number),
                  ],
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    _label(hi ? 'Tampered Amount (₹500)' : 'Tampered Amount (₹500)'),
                    _field(tamperedCtrl, '500', keyboard: TextInputType.number),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          _label(hi ? 'Custom JSON Body (optional)' : 'Custom JSON Body (optional)'),
          _field(
            payloadCtrl,
            '{"amount": 10}',
            maxLines: 3,
            keyboard: TextInputType.multiline,
          ),
          const SizedBox(height: 8),
          Wrap(
            spacing: 6,
            runSpacing: 6,
            children: [
              _preset('{"amount": 10}'),
              _preset('{"coins": 10, "win": true}'),
              _preset('{"bonus_amount": 10}'),
            ],
          ),
          const SizedBox(height: 6),
          CheckboxListTile(
            value: authorized,
            onChanged: (v) => setState(() => authorized = v ?? false),
            contentPadding: EdgeInsets.zero,
            controlAffinity: ListTileControlAffinity.leading,
            activeColor: kElectricEmerald,
            checkColor: kObsidianBg,
            title: Text(
              hi
                  ? 'Main confirm karta hoon ki yeh mera authorized test ID hai aur client permission hai.'
                  : 'I confirm I am testing on my own authorized test ID with client permission.',
              style: const TextStyle(color: Colors.white70, fontSize: 12),
            ),
          ),
        ],
      ),
    );
  }

  Widget _label(String text) => Padding(
        padding: const EdgeInsets.only(bottom: 5),
        child: Text(
          text,
          style: const TextStyle(color: kCyberCyan, fontSize: 11.5, fontWeight: FontWeight.w700),
        ),
      );

  Widget _field(
    TextEditingController ctrl,
    String hint, {
    bool obscure = false,
    int maxLines = 1,
    TextInputType? keyboard,
  }) {
    return TextField(
      controller: ctrl,
      obscureText: obscure,
      maxLines: maxLines,
      keyboardType: keyboard,
      style: const TextStyle(color: Colors.white, fontSize: 12.5),
      decoration: InputDecoration(
        hintText: hint,
        hintStyle: const TextStyle(color: Colors.white38, fontSize: 11.5),
        filled: true,
        fillColor: kObsidianBg.withOpacity(0.55),
        contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 11),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: BorderSide(color: kElectricEmerald.withOpacity(0.35)),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: BorderSide(color: kElectricEmerald.withOpacity(0.25)),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: kElectricEmerald),
        ),
      ),
    );
  }

  Widget _preset(String value) {
    return ActionChip(
      label: Text(value, style: const TextStyle(fontSize: 10, color: Colors.white70)),
      backgroundColor: kGlassSurface,
      side: BorderSide(color: kCyberCyan.withOpacity(0.4)),
      onPressed: () => _applyPreset(value),
    );
  }

  Widget _resultCard() {
    final data = result!;
    final verdict = (data['verdict'] ?? '').toString();
    final vulnerable = verdict == 'VULNERABLE_AMOUNT_CREDITED';
    final partial = verdict == 'PARTIAL_OR_UNVALIDATED_2XX';
    final accent = vulnerable ? kAlertCrimson : (partial ? kAlertOrange : kElectricEmerald);
    final banner = vulnerable
        ? (hi ? '🚨 VULNERABLE — ₹500 Added to Test ID!' : '🚨 VULNERABLE — ₹500 added to the test ID!')
        : partial
            ? (hi ? '⚠️ PARTIAL — 2xx mila, balance unchanged' : '⚠️ PARTIAL — 2xx returned, balance unchanged')
            : (hi ? '✅ PROTECTED — Server Blocked Tampering' : '✅ PROTECTED — server blocked tampering');

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Container(
          padding: const EdgeInsets.all(14),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(16),
            color: accent.withOpacity(0.14),
            border: Border.all(color: accent.withOpacity(0.8), width: 1.4),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                banner,
                style: TextStyle(color: accent, fontSize: 16, fontWeight: FontWeight.w900),
              ),
              const SizedBox(height: 4),
              Text(
                (data['headline_en'] ?? data['verdict_label_en'] ?? '').toString(),
                style: const TextStyle(color: Colors.white70, fontSize: 11.5),
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        Row(
          children: [
            Expanded(
              child: _metric(
                hi ? 'Before Balance' : 'Before Balance',
                _money(data['before_balance']),
                kCyberCyan,
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: _metric(
                hi ? 'Sent (Tampered)' : 'Sent (Tampered)',
                _money(data['tampered_amount']),
                kAlertOrange,
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: _metric(
                hi ? 'After Balance' : 'After Balance',
                _money(data['after_balance']),
                accent,
              ),
            ),
          ],
        ),
        const SizedBox(height: 10),
        FrostedGlassCard(
          borderColor: accent.withOpacity(0.5),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                hi ? 'Kya hua (Hindi)' : 'What happened (English)',
                style: TextStyle(color: accent, fontWeight: FontWeight.w800, fontSize: 12.5),
              ),
              const SizedBox(height: 6),
              Text(
                (hi ? data['proof_summary_hi'] : data['proof_summary_en'] ?? '').toString(),
                style: const TextStyle(color: Colors.white70, fontSize: 11.5, height: 1.4),
              ),
              const SizedBox(height: 8),
              Text(
                'Balance diff: ${_money(data['diff_balance'])}  •  HTTP: ${data['tampered_request']?['status'] ?? '--'}',
                style: const TextStyle(color: kCyberCyan, fontSize: 11),
              ),
              const SizedBox(height: 4),
              Text(
                'Unauth: HTTP ${data['unauth_check']?['status'] ?? '--'}  •  Replay: HTTP ${data['replay_check']?['status'] ?? '--'}'
                '  •  Idempotency: ${(data['replay_check']?['guard_present'] == true) ? "present" : "missing"}',
                style: const TextStyle(color: Colors.white54, fontSize: 10.5),
              ),
              const SizedBox(height: 4),
              Text(
                'Token: ${data['token_masked'] ?? '(none)'}  •  Engine: ${data['engine'] ?? 'rule-based'}',
                style: const TextStyle(color: Colors.white38, fontSize: 10.5),
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        Row(
          children: [
            Expanded(
              child: ElevatedButton.icon(
                onPressed: pdfLoading ? null : _downloadPdf,
                icon: const Icon(Icons.picture_as_pdf_rounded, size: 17),
                label: Text(
                  pdfLoading
                      ? (hi ? 'PDF ban raha...' : 'Building PDF...')
                      : (hi ? 'Download PoC PDF Report' : 'Download PoC PDF Report'),
                  style: const TextStyle(fontWeight: FontWeight.w800, fontSize: 12),
                ),
                style: ElevatedButton.styleFrom(
                  backgroundColor: kElectricEmerald,
                  foregroundColor: kObsidianBg,
                ),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: OutlinedButton.icon(
                onPressed: () => _copy('Server fix', data['server_fix']?.toString()),
                icon: const Icon(Icons.copy_rounded, size: 16),
                label: Text(
                  hi ? 'Copy Server Fix' : 'Copy Server Fix',
                  style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w800),
                ),
                style: OutlinedButton.styleFrom(
                  foregroundColor: kCyberCyan,
                  side: const BorderSide(color: kCyberCyan),
                ),
              ),
            ),
          ],
        ),
      ],
    );
  }

  Widget _metric(String label, String value, Color accent) {
    return Container(
      padding: const EdgeInsets.symmetric(vertical: 14, horizontal: 8),
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(14),
        color: kGlassSurface,
        border: Border.all(color: accent.withOpacity(0.6)),
      ),
      child: Column(
        children: [
          Text(
            label,
            textAlign: TextAlign.center,
            style: const TextStyle(color: Colors.white54, fontSize: 10),
          ),
          const SizedBox(height: 5),
          Text(
            value,
            textAlign: TextAlign.center,
            style: TextStyle(color: accent, fontSize: 17, fontWeight: FontWeight.w900),
          ),
        ],
      ),
    );
  }
}
