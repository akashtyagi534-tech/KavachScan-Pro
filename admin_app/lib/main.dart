import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;

const String kDefaultApiBase =
    "https://ais-pre-orps6lj7o4wiul54z5ok53-159986511094.asia-southeast1.run.app";

void main() => runApp(const KavachAdminApp());

class KavachAdminApp extends StatelessWidget {
  const KavachAdminApp({super.key});
  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      title: 'KavachScan Master Admin',
      theme: ThemeData.dark(useMaterial3: true).copyWith(
        scaffoldBackgroundColor: const Color(0xFF070B14),
        colorScheme: ColorScheme.fromSeed(
          seedColor: Colors.redAccent,
          brightness: Brightness.dark,
        ),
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
  final pinCtrl = TextEditingController();
  bool unlocked = false;
  bool loading = false;
  String? authError;

  List<dynamic> redAlerts = [];
  List<dynamic> users = [];
  List<dynamic> keySlots = [
    {"slot": 1, "name": "Primary Key Slot 1", "masked": "•••••••••••• (Server Env)", "active": true},
    {"slot": 2, "name": "Backup Failover Key 2", "masked": "•••••••••••• (Server Env)", "active": false},
    {"slot": 3, "name": "Backup Failover Key 3", "masked": "•••••••••••• (Server Env)", "active": false},
  ];

  // Tab 3: AI API Keys & Model Control State
  final key1Ctrl = TextEditingController();
  final key2Ctrl = TextEditingController();
  final key3Ctrl = TextEditingController();
  final customEndpointCtrl = TextEditingController();
  String activeAiModel = "gemini-2.5-flash";
  bool failoverEnabled = true;
  int dailyFreeScans = 5;
  bool vipPaywallEnabled = false;
  bool savingConfig = false;
  String? configStatusMsg;
  bool testingAi = false;
  String? aiTestResultLabel;

  // Tab 4: 24x7 Watchdog & VIP License Keys State
  final telegramChatIdCtrl = TextEditingController();
  final watchdogTargetsCtrl = TextEditingController(text: "https://example.com");
  bool watchdogEnabled = true;
  bool testingWatchdog = false;
  String? watchdogSummary;
  List<dynamic> vipKeys = [];

  Future<void> fetchAdminData() async {
    final pin = pinCtrl.text.trim();
    if (pin.length < 4) {
      setState(() => authError = "Admin PIN must be at least 4 characters");
      return;
    }
    setState(() {
      loading = true;
      authError = null;
    });
    try {
      final res = await http
          .get(Uri.parse("$kDefaultApiBase/api/admin/red-alerts?pin=$pin"))
          .timeout(const Duration(seconds: 12));
      if (res.statusCode == 200) {
        final data = jsonDecode(res.body) as Map<String, dynamic>;
        final cfg = (data["admin_config"] as Map<String, dynamic>?) ?? {};
        setState(() {
          unlocked = true;
          redAlerts = (data["red_alerts"] as List<dynamic>?) ?? [];
          users = (data["users"] as List<dynamic>?) ?? [];
          if (data["key_slots"] != null) {
            keySlots = data["key_slots"] as List<dynamic>;
          }
          activeAiModel = (cfg["active_ai_model"] ?? "gemini-2.5-flash").toString();
          if (!["gemini-2.5-flash", "gemini-2.5-pro", "gemini-3.1-flash-lite", "gemini-4-hydrogen"].contains(activeAiModel)) {
            activeAiModel = "gemini-2.5-flash";
          }
          customEndpointCtrl.text = (cfg["custom_ai_endpoint"] ?? "").toString();
          failoverEnabled = cfg["failover_enabled"] != false;
          dailyFreeScans = (cfg["daily_free_scans"] is int) ? cfg["daily_free_scans"] as int : 5;
          vipPaywallEnabled = cfg["vip_paywall_enabled"] == true;
          telegramChatIdCtrl.text = (cfg["telegram_chat_id"] ?? "").toString();
          watchdogEnabled = cfg["watchdog_enabled"] != false;
          final targets = (cfg["watchdog_targets"] as List<dynamic>?) ?? ["https://example.com"];
          watchdogTargetsCtrl.text = targets.join(", ");
          vipKeys = (cfg["vip_license_keys"] as List<dynamic>?) ?? [];
        });
        return;
      } else {
        final errData = jsonDecode(res.body);
        setState(() => authError = (errData["detail"] ?? "Invalid Master Admin PIN").toString());
      }
    } catch (e) {
      setState(() => authError = "Connection error: $e");
    } finally {
      if (mounted) setState(() => loading = false);
    }
  }

  Future<void> saveAiAndSystemConfig() async {
    setState(() {
      savingConfig = true;
      configStatusMsg = null;
    });
    try {
      final res = await http
          .post(
            Uri.parse("$kDefaultApiBase/api/admin/system-config?pin=${pinCtrl.text.trim()}"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({
              "pin": pinCtrl.text.trim(),
              "active_ai_model": activeAiModel,
              "custom_ai_endpoint": customEndpointCtrl.text.trim(),
              "failover_enabled": failoverEnabled,
              "daily_free_scans": dailyFreeScans,
              "vip_paywall_enabled": vipPaywallEnabled,
              "telegram_chat_id": telegramChatIdCtrl.text.trim(),
              "watchdog_enabled": watchdogEnabled,
              "watchdog_targets": watchdogTargetsCtrl.text
                  .split(",")
                  .map((e) => e.trim())
                  .where((e) => e.isNotEmpty)
                  .toList(),
              "primary_ai_key": key1Ctrl.text.trim(),
              "backup_ai_key_2": key2Ctrl.text.trim(),
              "backup_ai_key_3": key3Ctrl.text.trim(),
            }),
          )
          .timeout(const Duration(seconds: 12));
      if (res.statusCode == 200) {
        key1Ctrl.clear();
        key2Ctrl.clear();
        key3Ctrl.clear();
        setState(() => configStatusMsg = "Saved ✅ AI Keys (Masked on Server), Model & Failover updated!");
        await fetchAdminData();
      } else {
        setState(() => configStatusMsg = "Error saving configuration (${res.statusCode})");
      }
    } catch (e) {
      setState(() => configStatusMsg = "Network error saving config: $e");
    } finally {
      if (mounted) setState(() => savingConfig = false);
    }
  }

  Future<void> testAiConnectionLive() async {
    setState(() {
      testingAi = true;
      aiTestResultLabel = null;
    });
    try {
      final res = await http
          .post(
            Uri.parse("$kDefaultApiBase/api/admin/test-ai?pin=${pinCtrl.text.trim()}"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({
              "pin": pinCtrl.text.trim(),
              "model": activeAiModel,
            }),
          )
          .timeout(const Duration(seconds: 15));
      final data = jsonDecode(res.body) as Map<String, dynamic>;
      setState(() {
        aiTestResultLabel =
            "${data['status_label'] ?? (data['connected'] == true ? 'Connected ✅' : 'Invalid Key ❌')} — ${data['used_slot'] ?? data['detail'] ?? ''}";
      });
    } catch (e) {
      setState(() => aiTestResultLabel = "Invalid Key / Connection Error ❌ ($e)");
    } finally {
      if (mounted) setState(() => testingAi = false);
    }
  }

  Future<void> generateNewVipLicenseKey() async {
    try {
      final res = await http
          .post(
            Uri.parse("$kDefaultApiBase/api/admin/generate-vip-key?pin=${pinCtrl.text.trim()}"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({"pin": pinCtrl.text.trim()}),
          )
          .timeout(const Duration(seconds: 10));
      if (res.statusCode == 200) {
        final data = jsonDecode(res.body) as Map<String, dynamic>;
        setState(() {
          vipKeys = (data["vip_license_keys"] as List<dynamic>?) ?? vipKeys;
        });
      }
    } catch (_) {}
  }

  Future<void> runLiveWatchdogTest() async {
    setState(() {
      testingWatchdog = true;
      watchdogSummary = null;
    });
    try {
      final res = await http
          .post(
            Uri.parse("$kDefaultApiBase/api/admin/test-watchdog?pin=${pinCtrl.text.trim()}"),
            headers: {"Content-Type": "application/json"},
            body: jsonEncode({"pin": pinCtrl.text.trim()}),
          )
          .timeout(const Duration(seconds: 15));
      if (res.statusCode == 200) {
        final data = jsonDecode(res.body) as Map<String, dynamic>;
        setState(() => watchdogSummary = (data["summary_hi"] ?? "Watchdog scan complete ✅").toString());
      }
    } catch (e) {
      setState(() => watchdogSummary = "Watchdog test error: $e");
    } finally {
      if (mounted) setState(() => testingWatchdog = false);
    }
  }

  void showVoiceAlertModal(Map<String, dynamic> f) {
    HapticFeedback.mediumImpact();
    showModalBottomSheet(
      context: context,
      backgroundColor: const Color(0xFF0F1624),
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(24)),
      ),
      builder: (ctx) => Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const Icon(Icons.record_voice_over, size: 48, color: Colors.amberAccent),
            const SizedBox(height: 12),
            const Text(
              "Master Admin Voice Briefing",
              style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold, color: Colors.redAccent),
            ),
            const SizedBox(height: 12),
            Text(
              (f["voice_narration_hi"] ?? f["attack_risk_hi"] ?? "").toString(),
              textAlign: TextAlign.center,
              style: const TextStyle(fontSize: 15, height: 1.5),
            ),
            const SizedBox(height: 20),
            FilledButton(
              onPressed: () => Navigator.pop(ctx),
              child: const Text("Close"),
            ),
          ],
        ),
      ),
    );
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
              const Icon(Icons.admin_panel_settings, size: 68, color: Colors.redAccent),
              const SizedBox(height: 16),
              const Text(
                "KavachScan Red-Alert Master Control",
                style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold),
              ),
              const SizedBox(height: 16),
              TextField(
                controller: pinCtrl,
                obscureText: true,
                decoration: const InputDecoration(
                  labelText: "Enter Master Admin PIN / Password",
                  border: OutlineInputBorder(),
                ),
              ),
              if (authError != null) ...[
                const SizedBox(height: 10),
                Text(authError!, style: const TextStyle(color: Colors.redAccent, fontSize: 12)),
              ],
              const SizedBox(height: 16),
              SizedBox(
                width: double.infinity,
                child: FilledButton.icon(
                  style: FilledButton.styleFrom(
                    backgroundColor: Colors.redAccent,
                    foregroundColor: Colors.white,
                    padding: const EdgeInsets.symmetric(vertical: 14),
                  ),
                  onPressed: loading ? null : fetchAdminData,
                  icon: const Icon(Icons.lock_open),
                  label: Text(loading ? "Verifying PIN..." : "Unlock Master Admin Panel"),
                ),
              ),
            ],
          ),
        ),
      );
    }

    return DefaultTabController(
      length: 4,
      child: Scaffold(
        appBar: AppBar(
          title: const Text("KavachScan Red-Alert Admin"),
          actions: [IconButton(icon: const Icon(Icons.refresh), onPressed: fetchAdminData)],
          bottom: TabBar(
            isScrollable: true,
            tabs: [
              Tab(text: "1. RED ALERTS (${redAlerts.length})"),
              Tab(text: "2. Users (${users.length})"),
              const Tab(text: "3. AI API Keys & Model"),
              const Tab(text: "4. 24×7 Watchdog & VIP"),
            ],
          ),
        ),
        body: TabBarView(
          children: [
            // TAB 1: RED ALERTS FEED (ZERO-NOISE RULE)
            redAlerts.isEmpty
                ? const Center(child: Text("Zero Red Alerts — All recent scans are 100% clean."))
                : ListView.builder(
                    padding: const EdgeInsets.all(12),
                    itemCount: redAlerts.length,
                    itemBuilder: (_, i) {
                      final a = redAlerts[i];
                      final bugs = (a["findings"] as List<dynamic>?) ?? [];
                      return Card(
                        color: const Color(0x8CB71C1C),
                        margin: const EdgeInsets.only(bottom: 12),
                        child: ExpansionTile(
                          leading: const Icon(Icons.warning_amber_rounded, color: Colors.redAccent, size: 32),
                          title: Text(
                            "${a["target_name"]} (${a["target_type"]})",
                            style: const TextStyle(fontWeight: FontWeight.bold),
                          ),
                          subtitle: Text(
                            "By: ${a["user_name"]} | ${a["user_mobile"]}\nEmail: ${a["user_email"]} | Score: ${a["security_score"]}/100",
                            style: const TextStyle(fontSize: 12),
                          ),
                          children: bugs
                              .map(
                                (b) => ListTile(
                                  title: Text("[${b["severity"]}] ${b["title_hi"] ?? b["title_en"]}"),
                                  subtitle: Text("Location: ${b["exact_location"]}\n${b["attack_risk_hi"] ?? b["attack_risk_en"]}"),
                                  trailing: IconButton(
                                    icon: const Icon(Icons.volume_up, color: Colors.amberAccent),
                                    onPressed: () => showVoiceAlertModal(Map<String, dynamic>.from(b as Map)),
                                  ),
                                ),
                              )
                              .toList(),
                        ),
                      );
                    },
                  ),

            // TAB 2: REGISTERED USERS
            ListView.builder(
              padding: const EdgeInsets.all(12),
              itemCount: users.length,
              itemBuilder: (_, i) {
                final u = users[i];
                return Card(
                  child: ListTile(
                    leading: const CircleAvatar(child: Icon(Icons.person)),
                    title: Text("${u["full_name"]} • ${u["mobile"]}"),
                    subtitle: Text(
                      "Email: ${u["email"]}\nRed-Alert Scans: ${u["vulnerable_scans_count"]} | VIP: ${u["is_vip"] == true ? 'YES 👑' : 'Free'}",
                    ),
                  ),
                );
              },
            ),

            // TAB 3: 3-KEY AI API MANAGER, AUTOMATIC FAILOVER & MODEL SWITCHER
            ListView(
              padding: const EdgeInsets.all(16),
              children: [
                const Text(
                  "Dynamic 3-Slot AI Key Manager (No-Rebuild Failover)",
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold, color: Colors.amberAccent),
                ),
                const SizedBox(height: 6),
                const Text(
                  "Keys are stored securely on the backend and masked as ••••••••. If Slot 1 hits rate limits, the server automatically fails over to Slot 2 & Slot 3.",
                  style: TextStyle(fontSize: 12, color: Colors.white70),
                ),
                const SizedBox(height: 12),
                ...keySlots.map(
                  (slot) => Card(
                    color: const Color(0xFF101826),
                    child: ListTile(
                      dense: true,
                      leading: Icon(
                        Icons.vpn_key,
                        color: slot["active"] == true ? Colors.greenAccent : Colors.grey,
                      ),
                      title: Text("${slot['name']}"),
                      subtitle: Text("Server Status: ${slot['masked']}", style: const TextStyle(fontFamily: 'monospace')),
                    ),
                  ),
                ),
                const SizedBox(height: 12),
                TextField(
                  controller: key1Ctrl,
                  obscureText: true,
                  decoration: const InputDecoration(
                    labelText: "Update Primary AI API Key (Slot 1)",
                    hintText: "•••••••• (Leave blank to keep current key)",
                    border: OutlineInputBorder(),
                  ),
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: key2Ctrl,
                  obscureText: true,
                  decoration: const InputDecoration(
                    labelText: "Update Backup AI Key 2 (Auto-Failover Slot 2)",
                    hintText: "•••••••• (Leave blank to keep current key)",
                    border: OutlineInputBorder(),
                  ),
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: key3Ctrl,
                  obscureText: true,
                  decoration: const InputDecoration(
                    labelText: "Update Backup AI Key 3 (Auto-Failover Slot 3)",
                    hintText: "•••••••• (Leave blank to keep current key)",
                    border: OutlineInputBorder(),
                  ),
                ),
                const SizedBox(height: 14),
                DropdownButtonFormField<String>(
                  value: activeAiModel,
                  decoration: const InputDecoration(
                    labelText: "Active AI Security Expert Model",
                    border: OutlineInputBorder(),
                  ),
                  items: const [
                    DropdownMenuItem(value: "gemini-2.5-flash", child: Text("gemini-2.5-flash (Fast Hinglish Copilot)")),
                    DropdownMenuItem(value: "gemini-2.5-pro", child: Text("gemini-2.5-pro (Deep Reverse-Eng Reasoning)")),
                    DropdownMenuItem(value: "gemini-3.1-flash-lite", child: Text("gemini-3.1-flash-lite (Ultra Low Latency)")),
                    DropdownMenuItem(value: "gemini-4-hydrogen", child: Text("gemini-4-hydrogen (Default Server Alias)")),
                  ],
                  onChanged: (v) {
                    if (v != null) setState(() => activeAiModel = v);
                  },
                ),
                const SizedBox(height: 10),
                SwitchListTile(
                  value: failoverEnabled,
                  onChanged: (v) => setState(() => failoverEnabled = v),
                  title: const Text("Automatic 3-Key Failover (Zero Downtime)"),
                  subtitle: const Text("Auto-switch Key 1 → Key 2 → Key 3 on quota limit"),
                ),
                if (configStatusMsg != null) ...[
                  const SizedBox(height: 8),
                  Text(configStatusMsg!, style: const TextStyle(color: Colors.greenAccent, fontWeight: FontWeight.bold)),
                ],
                if (aiTestResultLabel != null) ...[
                  const SizedBox(height: 8),
                  Text(aiTestResultLabel!, style: const TextStyle(color: Colors.amberAccent, fontWeight: FontWeight.bold)),
                ],
                const SizedBox(height: 12),
                Row(
                  children: [
                    Expanded(
                      child: FilledButton.icon(
                        style: FilledButton.styleFrom(backgroundColor: Colors.redAccent, foregroundColor: Colors.white),
                        onPressed: savingConfig ? null : saveAiAndSystemConfig,
                        icon: const Icon(Icons.save),
                        label: Text(savingConfig ? "Saving..." : "Save AI Config"),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: OutlinedButton.icon(
                        onPressed: testingAi ? null : testAiConnectionLive,
                        icon: const Icon(Icons.bolt),
                        label: Text(testingAi ? "Testing..." : "Test API Connection"),
                      ),
                    ),
                  ],
                ),
              ],
            ),

            // TAB 4: 24x7 WATCHDOG & VIP LICENSE KEY GENERATOR
            ListView(
              padding: const EdgeInsets.all(16),
              children: [
                const Text(
                  "24×7 Autonomous Watchdog & Telegram Alerts",
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold, color: Colors.amberAccent),
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: telegramChatIdCtrl,
                  decoration: const InputDecoration(
                    labelText: "Telegram Admin Chat ID (for Instant Red-Alert Push)",
                    hintText: "e.g. 123456789",
                    border: OutlineInputBorder(),
                  ),
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: watchdogTargetsCtrl,
                  decoration: const InputDecoration(
                    labelText: "24×7 Watchdog Monitored URLs (Comma-separated)",
                    border: OutlineInputBorder(),
                  ),
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    Expanded(
                      child: FilledButton.icon(
                        onPressed: savingConfig ? null : saveAiAndSystemConfig,
                        icon: const Icon(Icons.save),
                        label: const Text("Save Watchdog"),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: OutlinedButton.icon(
                        onPressed: testingWatchdog ? null : runLiveWatchdogTest,
                        icon: const Icon(Icons.radar),
                        label: Text(testingWatchdog ? "Probing..." : "Run Watchdog Now"),
                      ),
                    ),
                  ],
                ),
                if (watchdogSummary != null) ...[
                  const SizedBox(height: 8),
                  Text(watchdogSummary!, style: const TextStyle(color: Colors.greenAccent, fontSize: 12)),
                ],
                const Divider(height: 28),
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    const Text(
                      "Pro VIP License Key Generator",
                      style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold, color: Colors.amberAccent),
                    ),
                    FilledButton.icon(
                      style: FilledButton.styleFrom(backgroundColor: Colors.amber, foregroundColor: Colors.black),
                      onPressed: generateNewVipLicenseKey,
                      icon: const Icon(Icons.add, size: 18),
                      label: const Text("Generate Key", style: TextStyle(fontWeight: FontWeight.bold)),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                ...vipKeys.map(
                  (k) => Card(
                    color: const Color(0xFF101826),
                    child: ListTile(
                      dense: true,
                      title: Text(
                        "${k['key']}",
                        style: const TextStyle(fontFamily: 'monospace', fontWeight: FontWeight.bold, color: Colors.amberAccent),
                      ),
                      subtitle: Text(
                        k["redeemed_by"] != null ? "Redeemed by: ${k['redeemed_by']}" : "Available (Unclaimed)",
                        style: const TextStyle(fontSize: 11),
                      ),
                      trailing: IconButton(
                        icon: const Icon(Icons.copy, size: 18),
                        onPressed: () {
                          Clipboard.setData(ClipboardData(text: k["key"].toString()));
                          ScaffoldMessenger.of(context).showSnackBar(
                            SnackBar(content: Text("Copied ${k['key']}")),
                          );
                        },
                      ),
                    ),
                  ),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}
