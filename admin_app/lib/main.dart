import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:flutter_tts/flutter_tts.dart';
import 'package:http/http.dart' as http;

const String kApiBase = "https://kavachscan-pro-api.onrender.com";

void main() => runApp(const KavachAdminApp());

class KavachAdminApp extends StatelessWidget {
  const KavachAdminApp({super.key});
  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      title: 'KavachScan Master Admin',
      theme: ThemeData.dark(useMaterial3: true).copyWith(
        colorScheme: ColorScheme.fromSeed(seedColor: Colors.redAccent, brightness: Brightness.dark),
      ),
      home: const AdminHomeScreen(),
    );
  }
}

class AdminHomeScreen extends StatefulWidget {
  const AdminHomeScreen({super.key});
  @override
  State<AdminHomeScreen> createState() => _AdminHomeScreenState();
}

class _AdminHomeScreenState extends State<AdminHomeScreen> {
  final pinCtrl = TextEditingController(text: "998877");
  final FlutterTts tts = FlutterTts();
  bool unlocked = false;
  bool loading = false;
  List<dynamic> redAlerts = [];
  List<dynamic> users = [];

  Future<void> fetchAdminData() async {
    setState(() => loading = true);
    try {
      final res = await http.get(Uri.parse("$kApiBase/api/admin/red-alerts?pin=${pinCtrl.text.trim()}"));
      if (res.statusCode == 200) {
        final data = jsonDecode(res.body);
        setState(() {
          unlocked = true;
          redAlerts = data["red_alerts"] ?? [];
          users = data["users"] ?? [];
        });
      }
    } finally {
      setState(() => loading = false);
    }
  }

  Future<void> speakAlert(Map<String, dynamic> f) async {
    await tts.stop();
    await tts.setLanguage("hi-IN");
    await tts.setSpeechRate(0.48);
    await tts.speak(f["voice_narration_hi"].toString());
  }

  @override
  Widget build(BuildContext context) {
    if (!unlocked) {
      return Scaffold(
        appBar: AppBar(title: const Text("KavachScan Master Admin")),
        body: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              const Icon(Icons.admin_panel_settings, size: 64, color: Colors.redAccent),
              const SizedBox(height: 16),
              TextField(controller: pinCtrl, obscureText: true, decoration: const InputDecoration(labelText: "Master Admin PIN")),
              const SizedBox(height: 16),
              FilledButton(onPressed: loading ? null : fetchAdminData, child: const Text("Unlock Admin Panel")),
            ],
          ),
        ),
      );
    }

    return DefaultTabController(
      length: 2,
      child: Scaffold(
        appBar: AppBar(
          title: const Text("KavachScan Red-Alert Admin"),
          actions: [IconButton(icon: const Icon(Icons.refresh), onPressed: fetchAdminData)],
          bottom: TabBar(tabs: [
            Tab(text: "RED ALERTS (${redAlerts.length})"),
            Tab(text: "Users (${users.length})"),
          ]),
        ),
        body: TabBarView(
          children: [
            // TAB 1: ONLY VULNERABLE TARGETS (RED ALERTS)
            ListView.builder(
              padding: const EdgeInsets.all(12),
              itemCount: redAlerts.length,
              itemBuilder: (_, i) {
                final a = redAlerts[i];
                final bugs = (a["findings"] as List<dynamic>?) ?? [];
                return Card(
                  color: Colors.red.shade900.withOpacity(0.55),
                  margin: const EdgeInsets.only(bottom: 12),
                  child: ExpansionTile(
                    leading: const Icon(Icons.warning_amber_rounded, color: Colors.redAccent, size: 32),
                    title: Text("${a["target_name"]} (${a["target_type"]})", style: const TextStyle(fontWeight: FontWeight.bold)),
                    subtitle: Text(
                      "By: ${a["user_name"]} | ${a["user_mobile"]}\nEmail: ${a["user_email"]} | Score: ${a["security_score"]}/100",
                      style: const TextStyle(fontSize: 12),
                    ),
                    children: bugs.map((b) => ListTile(
                          title: Text("[${b["severity"]}] ${b["title_hi"]}"),
                          subtitle: Text("Location: ${b["exact_location"]}\n${b["attack_risk_hi"]}"),
                          trailing: IconButton(
                            icon: const Icon(Icons.volume_up, color: Colors.amberAccent),
                            onPressed: () => speakAlert(b),
                          ),
                        )).toList(),
                  ),
                );
              },
            ),
            // TAB 2: REGISTERED USERS INSPECTOR
            ListView.builder(
              padding: const EdgeInsets.all(12),
              itemCount: users.length,
              itemBuilder: (_, i) {
                final u = users[i];
                return Card(
                  child: ListTile(
                    leading: const CircleAvatar(child: Icon(Icons.person)),
                    title: Text("${u["full_name"]} • ${u["mobile"]}"),
                    subtitle: Text("Email: ${u["email"]}\nRed-Alert Scans: ${u["vulnerable_scans_count"]}"),
                  ),
                );
              },
            ),
          ],
        ),
      ),
    );
  }
}
