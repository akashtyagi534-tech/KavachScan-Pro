import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:flutter_tts/flutter_tts.dart';
import 'package:file_picker/file_picker.dart';
import 'package:http/http.dart' as http;

const String kApiBase = "https://kavachscan-pro-api.onrender.com";

void main() => runApp(const KavachScanClientApp());

class KavachScanClientApp extends StatefulWidget {
  const KavachScanClientApp({super.key});
  @override
  State<KavachScanClientApp> createState() => _KavachScanClientAppState();
}

class _KavachScanClientAppState extends State<KavachScanClientApp> {
  bool isHindi = true;
  Map<String, dynamic>? currentUser;

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      title: 'KavachScan Pro',
      theme: ThemeData.dark(useMaterial3: true).copyWith(
        colorScheme: ColorScheme.fromSeed(seedColor: const Color(0xFF00E676), brightness: Brightness.dark),
      ),
      home: currentUser == null
          ? AuthScreen(
              isHindi: isHindi,
              onToggleLang: () => setState(() => isHindi = !isHindi),
              onAuthenticated: (u) => setState(() => currentUser = u),
            )
          : AuditDashboardScreen(
              user: currentUser!,
              isHindi: isHindi,
              onToggleLang: () => setState(() => isHindi = !isHindi),
            ),
    );
  }
}

class AuthScreen extends StatefulWidget {
  final bool isHindi;
  final VoidCallback onToggleLang;
  final Function(Map<String, dynamic>) onAuthenticated;
  const AuthScreen({super.key, required this.isHindi, required this.onToggleLang, required this.onAuthenticated});
  @override
  State<AuthScreen> createState() => _AuthScreenState();
}

class _AuthScreenState extends State<AuthScreen> {
  bool isSignup = true;
  bool loading = false;
  final nameCtrl = TextEditingController();
  final mobileCtrl = TextEditingController();
  final emailCtrl = TextEditingController();
  final passCtrl = TextEditingController();
  String? errorMsg;

  Future<void> submit() async {
    setState(() { loading = true; errorMsg = null; });
    final endpoint = isSignup ? "/api/auth/register" : "/api/auth/login";
    try {
      final res = await http.post(
        Uri.parse("$kApiBase$endpoint"),
        headers: {"Content-Type": "application/json"},
        body: jsonEncode({
          "full_name": nameCtrl.text,
          "mobile": mobileCtrl.text,
          "email": emailCtrl.text,
          "password": passCtrl.text,
        }),
      );
      final data = jsonDecode(res.body);
      if (res.statusCode == 200 && data["ok"] == true) {
        widget.onAuthenticated(data["user"]);
      } else {
        setState(() => errorMsg = data["detail"]?.toString() ?? "Auth failed");
      }
    } catch (e) {
      setState(() => errorMsg = "Server waking up, please retry in 5 seconds.");
    } finally {
      setState(() => loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final hi = widget.isHindi;
    return Scaffold(
      appBar: AppBar(
        title: const Text("KavachScan Pro"),
        actions: [
          TextButton(
            onPressed: widget.onToggleLang,
            child: Text(hi ? "English" : "हिंदी", style: const TextStyle(fontWeight: FontWeight.bold)),
          )
        ],
      ),
      body: Padding(
        padding: const EdgeInsets.all(20),
        child: ListView(
          children: [
            const Icon(Icons.shield_outlined, size: 64, color: Color(0xFF00E676)),
            const SizedBox(height: 12),
            Text(
              hi ? "1-क्लिक सिक्योरिटी और EOF ऑडिटर" : "1-Click Security & EOF Auditor",
              textAlign: TextAlign.center,
              style: const TextStyle(fontSize: 20, fontWeight: FontWeight.bold),
            ),
            const SizedBox(height: 20),
            if (isSignup) TextField(controller: nameCtrl, decoration: InputDecoration(labelText: hi ? "पूरा नाम (Full Name)" : "Full Name")),
            const SizedBox(height: 12),
            TextField(controller: mobileCtrl, keyboardType: TextInputType.phone, decoration: InputDecoration(labelText: hi ? "मोबाइल नंबर (10 अंक)" : "10-Digit Mobile Number")),
            const SizedBox(height: 12),
            if (isSignup) TextField(controller: emailCtrl, keyboardType: TextInputType.emailAddress, decoration: InputDecoration(labelText: hi ? "ईमेल आईडी (Email ID)" : "Email ID")),
            const SizedBox(height: 12),
            TextField(controller: passCtrl, obscureText: true, decoration: InputDecoration(labelText: hi ? "पासवर्ड" : "Password")),
            const SizedBox(height: 16),
            if (errorMsg != null) Text(errorMsg!, style: const TextStyle(color: Colors.redAccent)),
            const SizedBox(height: 12),
            FilledButton(
              onPressed: loading ? null : submit,
              child: Text(loading ? "..." : (isSignup ? (hi ? "रजिस्टर करें" : "Create Account") : (hi ? "लॉगिन करें" : "Sign In"))),
            ),
            TextButton(
              onPressed: () => setState(() => isSignup = !isSignup),
              child: Text(isSignup ? (hi ? "पहले से अकाउंट है? लॉगिन करें" : "Already registered? Sign In") : (hi ? "नया अकाउंट बनाएं" : "New user? Register")),
            )
          ],
        ),
      ),
    );
  }
}

class AuditDashboardScreen extends StatefulWidget {
  final Map<String, dynamic> user;
  final bool isHindi;
  final VoidCallback onToggleLang;
  const AuditDashboardScreen({super.key, required this.user, required this.isHindi, required this.onToggleLang});
  @override
  State<AuditDashboardScreen> createState() => _AuditDashboardScreenState();
}

class _AuditDashboardScreenState extends State<AuditDashboardScreen> {
  final FlutterTts tts = FlutterTts();
  final urlCtrl = TextEditingController();
  bool authorized = true;
  bool scanning = false;
  Map<String, dynamic>? result;

  Future<void> speakFinding(Map<String, dynamic> f) async {
    await tts.stop();
    await tts.setLanguage(widget.isHindi ? "hi-IN" : "en-IN");
    await tts.setSpeechRate(0.48);
    final script = widget.isHindi ? f["voice_narration_hi"] : f["voice_narration_en"];
    await tts.speak(script.toString());
  }

  Future<void> scanWebsite() async {
    if (urlCtrl.text.trim().isEmpty) return;
    setState(() { scanning = true; result = null; });
    try {
      final res = await http.post(
        Uri.parse("$kApiBase/api/scan/website"),
        headers: {"Content-Type": "application/json"},
        body: jsonEncode({
          "url": urlCtrl.text.trim(),
          "user_name": widget.user["full_name"],
          "user_mobile": widget.user["mobile"],
          "user_email": widget.user["email"],
          "authorized": authorized,
        }),
      );
      setState(() => result = jsonDecode(res.body));
    } finally {
      setState(() => scanning = false);
    }
  }

  Future<void> scanFile(String mode) async {
    final picked = await FilePicker.platform.pickFiles(withData: true);
    if (picked == null || picked.files.single.bytes == null) return;
    setState(() { scanning = true; result = null; });
    try {
      final req = http.MultipartRequest("POST", Uri.parse("$kApiBase/api/scan/file"))
        ..fields["scan_mode"] = mode
        ..fields["user_name"] = widget.user["full_name"]
        ..fields["user_mobile"] = widget.user["mobile"]
        ..fields["user_email"] = widget.user["email"]
        ..fields["authorized"] = authorized.toString()
        ..files.add(http.MultipartFile.fromBytes("file", picked.files.single.bytes!, filename: picked.files.single.name));
      final streamed = await req.send();
      final body = await streamed.stream.bytesToString();
      setState(() => result = jsonDecode(body));
    } finally {
      setState(() => scanning = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final hi = widget.isHindi;
    final findings = (result?["findings"] as List<dynamic>?) ?? [];
    return Scaffold(
      appBar: AppBar(
        title: const Text("KavachScan Pro"),
        actions: [
          TextButton(
            onPressed: widget.onToggleLang,
            child: Text(hi ? "English" : "हिंदी", style: const TextStyle(fontWeight: FontWeight.bold)),
          )
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          CheckboxListTile(
            value: authorized,
            onChanged: (v) => setState(() => authorized = v ?? false),
            title: Text(hi ? "मैं पुष्टि करता हूँ कि यह वेबसाइट/ऐप/फ़ाइल मेरी है या मुझे ऑडिट की अनुमति है।" : "I confirm I own or have permission to audit this target.", style: const TextStyle(fontSize: 12)),
          ),
          TextField(
            controller: urlCtrl,
            decoration: InputDecoration(
              labelText: hi ? "वेबसाइट या API लिंक पेस्ट करें" : "Paste Website or API URL",
              suffixIcon: IconButton(icon: const Icon(Icons.search), onPressed: authorized && !scanning ? scanWebsite : null),
            ),
          ),
          const SizedBox(height: 12),
          Row(
            children: [
              Expanded(
                child: ElevatedButton.icon(
                  onPressed: authorized && !scanning ? () => scanFile("APK / OBB") : null,
                  icon: const Icon(Icons.android),
                  label: Text(hi ? "APK / OBB स्कैन" : "Scan APK / OBB"),
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: ElevatedButton.icon(
                  onPressed: authorized && !scanning ? () => scanFile("EOF Inspector") : null,
                  icon: const Icon(Icons.file_present),
                  label: Text(hi ? "EOF फ़ाइल चेक" : "EOF Inspector"),
                ),
              ),
            ],
          ),
          if (scanning) const Padding(padding: EdgeInsets.all(24), child: Center(child: CircularProgressIndicator())),
          if (result != null) ...[
            const SizedBox(height: 16),
            Card(
              color: result!["is_100_percent_safe"] == true ? Colors.green.shade900 : Colors.red.shade900,
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  children: [
                    Text("Security Score: ${result!["security_score"]}/100", style: const TextStyle(fontSize: 22, fontWeight: FontWeight.bold)),
                    const SizedBox(height: 6),
                    Text(result!["is_100_percent_safe"] == true
                        ? (hi ? "100% सुरक्षित! कोई लूपहोल नहीं मिला।" : "100% Safe! Zero vulnerabilities found.")
                        : (hi ? "चेतावनी! ${findings.length} कमज़ोरियाँ मिली हैं।" : "Alert! ${findings.length} vulnerabilities detected.")),
                  ],
                ),
              ),
            ),
            ...findings.map((f) => Card(
                  margin: const EdgeInsets.only(top: 10),
                  child: Padding(
                    padding: const EdgeInsets.all(14),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            Chip(label: Text(f["severity"]), backgroundColor: Colors.redAccent),
                            const Spacer(),
                            FilledButton.icon(
                              onPressed: () => speakFinding(f),
                              icon: const Icon(Icons.volume_up),
                              label: Text(hi ? "बोलकर सुनें" : "Listen"),
                            )
                          ],
                        ),
                        const SizedBox(height: 6),
                        Text(hi ? f["title_hi"] : f["title_en"], style: const TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
                        Text("Location: ${f["exact_location"]}", style: const TextStyle(color: Colors.amberAccent, fontSize: 12)),
                        const SizedBox(height: 6),
                        Text(hi ? f["attack_risk_hi"] : f["attack_risk_en"]),
                      ],
                    ),
                  ),
                )),
          ]
        ],
      ),
    );
  }
}
