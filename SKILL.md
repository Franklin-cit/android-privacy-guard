---
name: android-privacy-guard
description: >-
  Audit, explain, remediate, and verify Android/HyperOS/MIUI/OEM privacy and telemetry
  leakage (carrier DM probes, 72-hour behavior profile databases, XSOF cross-app risk
  interfaces, cloud antivirus scanners, HTMLViewer cloud-control host telemetry, and
  OneTrack/MSA telemetry) via Root or ADB. Use this skill when the user wants to detect
  phone/tablet privacy leaks, block system telemetry or anti-fraud profiling, or verify
  privacy hardening across reboots without causing app crashes, breaking cloud control
  or system updates, breaking VPNs, or exposing Root hiding.
---

# Android Privacy Guard (Audit, Conservative Remediation & Reboot Verification)

This skill guides you through a rigorous **3-Step Workflow** to detect, explain, remediate, and verify system-level privacy and telemetry leakage on Android devices (especially Xiaomi HyperOS/MIUI, and generalizable to OPPO ColorOS, vivo OriginOS, Honor MagicOS, and other China/Global ROMs).

> [!IMPORTANT]
> **Core Safety Principles (Must Follow at All Times)**
> 1. **Privacy Redaction**: Never log or persist the user's personal identifiers (IMEI, IMSI, ICCID, phone number MD5, GPS coordinates, Wi-Fi SSID/BSSID, device serial, or personal directory names) into shared notes or skill files.
> 2. **Clear & Objective Communication**: Always explain findings and technical mechanisms to the user in clear, objective natural language without exaggerated metaphors before executing changes.
> 3. **Conservative Zero-Crash Architecture**:
>    - **Never** uninstall or disable core system packages (`com.miui.securitycenter`, `com.miui.securitycore`, `com.xiaomi.xmsf`, `com.xiaomi.finddevice`, `com.android.htmlviewer`, `com.qualcomm.qti.poweroffalarm`) to prevent bootloops, settings failures, alarm breakage, or cloud-control loss.
>    - **Never** delete `/data/data/com.android.htmlviewer/databases/cloud_all_data.db` or `/data/user_de/0/com.android.htmlviewer/databases/cloud_all_data.db` (which stores system-wide cloud control configurations via `SettingsCloudControlService`) or `global_search_result_database`. Only revoke its identifier permissions (`READ_PHONE_STATE` and `READ_DEVICE_IDENTIFIERS`) and remove its OneTrack/MiPush telemetry files across both `/data/data/` and `/data/user_de/0/`.
>    - **Never** lock SQLite databases with `chmod 000` or `chattr +i` on 0-byte files (which throws `SQLiteCantOpenDatabaseException`), and **never** `pm disable` cross-app providers like `XSOFProvider` (which can throw `IllegalArgumentException: Unknown authority`). Instead, use the **SQLite `RAISE(IGNORE)` Trigger + Provider Shell** pattern.
>    - **Never** block `uid <= 10000` (such as `uid=1000` `android.uid.system` shared by packages like `com.miui.daemon`) in `iptables` UID rules or Android `cmd connectivity set-package-networking-enabled false`.
> 4. **Zero Root-Hiding Footprint**: Never bind-mount `/system/etc/hosts` or modify read-only system partitions so `/proc/mounts` and `/proc/self/mountinfo` stay 100% clean for `Zygisk Next` / `Shamiko`.
> 5. **100% VPN & Critical-Domain Compatibility**: Never alter `ip rule`, `ip route`, `fwmark`, or `nat`/`mangle` tables. Constrain domain string matching to DNS port `53` and TCP ports `80,443,8080,18080` (`--to 350`), and **never block** `fraud-detection.engine.miui.com` (NFC access cards), `eps.caict.ac.cn` / `gateway-papa.cloud.weizhi.com` (110/120 emergency location), or `resolver.msg.xiaomi.net` (MiPush).
> 6. **Full Reversibility**: Always create a pre-execution backup, support `--dry-run` previewing, and ensure 1-click rollback via [`scripts/rollback_privacy_guard.sh`](./scripts/rollback_privacy_guard.sh).

---

## Windows PowerShell 5.1 + ADB Execution Notes

- Windows PowerShell 5.1 does **not** support `&&` or `||`; chain commands with `;` and check `$LASTEXITCODE`.
- To avoid Windows CRLF (`\r\n`) issues and shell-quoting errors with complex pipes, execute `.sh` scripts via stdin after stripping `\r`:
  ```powershell
  $adb = "adb"
  (Get-Content -Raw "scripts\audit_privacy_leaks.sh").Replace("`r", "") | & $adb -s <SERIAL> shell "su -c sh"
  # Or for standard non-Root ADB shell:
  (Get-Content -Raw "scripts\audit_privacy_leaks.sh").Replace("`r", "") | & $adb -s <SERIAL> shell "sh"
  ```

---

## Step 1: Detect Privacy Leakage & Consult Reference Memo

1. **Read the Cross-Brand Leakage Reference Memo**:
   - Before running the audit, read [`references/leakage_reference_memo.md`](./references/leakage_reference_memo.md) to understand known telemetry interfaces, background daemons, local databases, cross-app risk permissions, dual-purpose system hosts (`com.android.htmlviewer`), multi-OEM packages (HyperOS, ColorOS, OriginOS, MagicOS), and domain purposes (including the 4 protected allowlist domains).
2. **Determine Connection & Privilege Level**:
   - Check connected devices (`adb devices -l`) and check whether the shell has Root access (`adb -s <SERIAL> shell "su -c id"`).
3. **Run the Automated Read-Only Audit (10 Checkpoints)**:
   - Execute [`scripts/audit_privacy_leaks.sh`](./scripts/audit_privacy_leaks.sh) on the target device (via stdin or `adb push` + `sh`).
   - If Root is available and `/data/local/tmp/audit_fd_copy.db` was extracted, pull it locally and inspect it using [`scripts/inspect_fraud_db.py`](./scripts/inspect_fraud_db.py) (strictly redacted; prints only aggregate row counts, sequence counters, UTC min/max timestamps, >72h retention flags, and trigger coverage):
     ```powershell
     adb -s <SERIAL> pull /data/local/tmp/audit_fd_copy.db .\audit_fd_copy.db
     python scripts/inspect_fraud_db.py .\audit_fd_copy.db
     ```
4. **Present Findings to the User**:
   - Summarize findings in clear, objective natural language:
     - Which background probes/processes and wakeup alarms are active across active Android users (`User 0`, Dual-Apps `User 999`, etc.), plus any `com.mobiletools.systemhelper` exported service surface.
     - Whether `fraud_detection_data.db` exists, how many rows and whether any table exceeds 72 hours (using `inspect_fraud_db.py` output without dumping PII).
     - Which installed third-party commercial apps hold `ACCESS_XSOF` and any callers recorded in `xsof_authority_preferences.xml`.
     - Whether `com.android.htmlviewer` (`HTML查看器`) has `READ_PHONE_STATE` / `READ_DEVICE_IDENTIFIERS` allowed or OneTrack/MiPush telemetry files alongside `cloud_all_data.db`.
     - Optional `com.miui.carlink` (CarWith) presence/OneTrack state (ask the user before disabling if unused; never disable without confirmation).
     - Current Private DNS, TUN VPN interface, and Chain 3 / `PRIVACY_GUARD` firewall status.

---

## Step 2: Preview & Execute Conservative Remediation (Root vs. Standard ADB)

Before applying changes:
- Explain the proposed plan and ask the user for confirmation.
- Ask explicitly if optional `--disable-carlink` (when `com.miui.carlink` is present and unused) or `--core-domains-only` (11 core domains vs. default 19 core + carrier DM + Global ROM domains) is desired.
- You can preview all mutations safely beforehand using `--dry-run` on either remediation script.

### Key Technical Explanations to Share with the User

- **Why third-party apps won't crash**:
  - Instead of deleting `fraud_detection_data.db` or setting its permissions to `000`, we empty the 8 tables, run `VACUUM`, and install 16 `BEFORE INSERT` / `BEFORE UPDATE` SQLite triggers (`SELECT RAISE(IGNORE);`). Write requests succeed silently with 0 stored rows, and `XSOFProvider` / `FraudDetectionProvider` return `0` rows normally.
- **Why system updates and cloud control won't break (`com.android.htmlviewer`)**:
  - On HyperOS/MIUI, `com.android.htmlviewer` hosts `SettingsCloudControlService` (`cloud_all_data.db`) and Settings search indexing (`global_search_result_database`). We keep the package enabled and preserve those databases, while revoking `READ_PHONE_STATE` and `READ_DEVICE_IDENTIFIERS` and removing only its OneTrack/MiPush/WebView telemetry files across `/data/data/` and `/data/user_de/0/`.
- **Why VPNs (`FlClash`, `Sing-box`, etc.) won't break**:
  - Root mode creates an isolated `PRIVACY_GUARD` chain in `iptables`/`ip6tables` `OUTPUT` without flushing `OUTPUT` or touching `ip rule` / `ip route` / `tun0`. Non-Root ADB mode uses Android 11+ native BPF Chain 3 (`cmd connectivity set-chain3-enabled true`), strictly checking `uid > 10000` so `uid=1000` (`android.uid.system`) is never blocked.
- **Why Root hiding (`Zygisk Next`) isn't affected**:
  - Zero `/system/etc/hosts` bind-mounts and zero system partition edits; `/proc/mounts` remains clean.
- **Why NFC door cards, 110/120 emergency calls, and MiPush still work**:
  - `fraud-detection.engine.miui.com` (NFC), `eps.caict.ac.cn` / `gateway-papa.cloud.weizhi.com` (110/120), and `resolver.msg.xiaomi.net` (MiPush) are explicitly excluded from blocking.
- **Full Reversibility**:
  - Original databases, package states, and `secure`/`global`/`system` settings are backed up before changes, and [`scripts/rollback_privacy_guard.sh`](./scripts/rollback_privacy_guard.sh) restores the initial state in one step.

### Execution Path A: Root Permission Available (Permanent Root or Temporary Root)

1. If `/data/local/tmp/audit_fd_copy.db` was pulled from the device (or using `--create`), run [`scripts/build_trigger_blackhole_db.py`](./scripts/build_trigger_blackhole_db.py) locally to generate `fd_clean.db` (preserving `PRAGMA user_version` and injecting 16 `SELECT RAISE(IGNORE);` triggers), and push `fd_clean.db` to `/data/local/tmp/fd_clean.db`:
   ```powershell
   python scripts/build_trigger_blackhole_db.py .\audit_fd_copy.db .\fd_clean.db
   adb -s <SERIAL> push .\fd_clean.db /data/local/tmp/fd_clean.db
   ```
2. Run [`scripts/apply_root_remediation.sh`](./scripts/apply_root_remediation.sh) via `su -c sh` (optionally `--dry-run` first, `--disable-carlink`, or `--core-domains-only`):
   - Automatically backs up `fraud_detection_data.db`, per-user disabled package lists, and `secure`/`global`/`system` settings to `/data/adb/privacy_guard_backup/` (or `/data/local/tmp/privacy_guard_backup/` on Temp Root / `uid=1000`).
   - Deploys the trigger-protected empty `fraud_detection_data.db` and cleans `/data/media/0` copies and XSOF caller logs.
   - Keeps `XSOFProvider` and `FraudDetectionProvider` enabled across all active users while disabling 11 internal background collectors and cleaning SecurityCenter's 8 internal telemetry DBs (`risky_app.db*`, `app_predict_data.db*`, `global_satisfaction_data.db*`, `month_report.db*`, `one_track_cloud*`, `onetrack*`, `universal_ot_monitor_db*`, `preload.db*`).
   - Decouples `com.android.htmlviewer` (revokes `READ_PHONE_STATE` & `READ_DEVICE_IDENTIFIERS`, wipes OneTrack/MiPush/WebView telemetry across `/data/data/` and `/data/user_de/0/` while preserving `cloud_all_data.db` and `global_search_result_database`).
   - Wipes probe databases and disables/uninstalls carrier DM probes and Xiaomi CN+Global (`com.miui.msa.global`) telemetry packages across all active users (`User 0`, `User 999`, etc.).
   - Installs `/data/adb/service.d/99_privacy_guard.sh` (or `/data/local/tmp/99_privacy_guard.sh` on Temp Root), which re-applies the DB blackhole, cleans SecurityCenter's 8 telemetry DBs on every boot, loads `PRIVACY_GUARD` `iptables`/`ip6tables` rules (`uid > 10000` + 19 or 11 domain blocks), and enforces hardened settings.
3. **Special Note for Temporary Root (`fastboot boot` / one-time Root)**:
   - Trigger blackholes in `fraud_detection_data.db`, component/package disables in `package-restrictions.xml`, wiped databases, and `settings` persist in `/data` permanently after losing Root.
   - Because `/data/adb/service.d/99_privacy_guard.sh` does not auto-run without persistent Root, advise importing [`rules/generated/clash_mihomo.yaml`](./rules/generated/clash_mihomo.yaml) or [`rules/generated/singbox_ruleset.json`](./rules/generated/singbox_ruleset.json) into the user's VPN client (`FlClash` / `Mihomo` / `Sing-box`) for persistent domain blocking.

### Execution Path B: Standard ADB Only (Non-Root Conservative Defense)

1. Run [`scripts/apply_adb_remediation.sh`](./scripts/apply_adb_remediation.sh) via standard `adb shell` (supports `--dry-run`, `--disable-carlink`, `--no-chain3`):
   - Backs up pre-execution per-user disabled package lists and `secure`/`global` settings to `/data/local/tmp/privacy_guard_adb_backup/`.
   - Disables/uninstalls removable probes and telemetry across Xiaomi CN+Global, ColorOS, OriginOS, and MagicOS packages present on the device across all active users.
   - Restricts background execution and `WAKE_LOCK` (including `com.miui.securityadd`), and revokes `READ_PHONE_STATE` / `READ_DEVICE_IDENTIFIERS` on `com.android.htmlviewer`.
   - Enables Android 11+ native BPF Chain 3 (`cmd connectivity set-chain3-enabled true`) and blocks networking on installed telemetry packages whose UID is verified `> 10000` (recording them in `chain3_blocked_pkgs.txt` for rollback).
   - Turns off accessible `secure`/`global` telemetry settings and removes `/sdcard` copies of `fraud_detection_data.db`.
   - Advises importing [`rules/generated/clash_mihomo.yaml`](./rules/generated/clash_mihomo.yaml), [`rules/generated/singbox_ruleset.json`](./rules/generated/singbox_ruleset.json), or [`rules/generated/adguard_filter.txt`](./rules/generated/adguard_filter.txt) into the user's VPN or Private DNS app for persistent domain blocking across reboots (since Android clears Chain 3 BPF rules on reboot).

---

## Step 3: Reboot, Post-OTA Re-Check & Stability Verification

After executing Step 2 (with user permission for reboot) or after an OTA / SecurityCenter app update:

1. Reboot the device (or pass `--no-wait` to `verify_post_reboot.sh` when auditing an already-booted device after an app/OTA update):
   ```powershell
   adb -s <SERIAL> reboot
   adb -s <SERIAL> wait-for-device
   ```
2. Run [`scripts/verify_post_reboot.sh`](./scripts/verify_post_reboot.sh) to verify all **8 Persistence & Stability Checkpoints**:
   1. **Boot Uptime**: Confirms fresh boot state (`uptime` and `sys.boot_completed=1`).
   2. **Zero Target Processes**: Confirms `ps -A` has zero running target probe/telemetry processes across all users.
   3. **Zero Wakeup Alarms**: Confirms `dumpsys alarm` has zero wakeup timers for removed probes/telemetry packages.
   4. **SecurityCenter Services, Internal DBs & CPU**: Confirms disabled collector services stay stopped, checks that SecurityCenter's 8 internal telemetry DBs stay cleaned, and verifies `com.miui.securitycenter` CPU usage is near `0.0%`.
   5. **HTMLViewer Integrity**: Confirms `Uid mode: READ_PHONE_STATE: ignore` & `READ_DEVICE_IDENTIFIERS: ignore` while `cloud_all_data.db` remains intact and `onetrack*` / `files/perf/` stay clean. (Note: Android 16 prints historical package timestamp rows alongside `Uid mode: ignore`; `Uid mode` enforces the block.)
   6. **System Settings Persistence**: Confirms `secure`, `global`, and `system` telemetry flags remain `0`.
   7. **Firewall, Mount Table & 72h DB Persistence**: Confirms `PRIVACY_GUARD` is at position `#1` in `iptables`/`ip6tables` `OUTPUT`, `/proc/mounts` has zero `/system/etc/hosts` mounts, and exports `/data/local/tmp/verify_fd_post_reboot.db`. Pull and validate strictly:
      ```powershell
      adb -s <SERIAL> pull /data/local/tmp/verify_fd_post_reboot.db .\verify_fd_post_reboot.db
      python scripts/inspect_fraud_db.py .\verify_fd_post_reboot.db --verify-blackhole
      ```
   8. **Zero Crash Logs**: Confirms `logcat -b crash` has zero application or system crashes (a single early-boot `init SIGABRT` / `crash_dump helper failed to exec` line under KernelSU is benign).

---

## Rollback Procedure (Restore to Pre-Execution State)

Whenever the user requests a rollback (or wants to restore original state):
- Run [`scripts/rollback_privacy_guard.sh`](./scripts/rollback_privacy_guard.sh) (supports `--dry-run` and `--restore-carlink`):
  - Removes `99_privacy_guard.sh` and `fd_clean_template.db`, flushes and deletes the `PRIVACY_GUARD` firewall chain, and restores `fraud_detection_data.db.bak`.
  - Re-enables all 13 SecurityCenter components (2 providers + 11 collector components) across all active users.
  - Re-installs/re-enables system packages, restores `AppOps` (`RUN_IN_BACKGROUND`, `RUN_ANY_IN_BACKGROUND`, `WAKE_LOCK`), and restores Chain 3 per-package networking (`cmd connectivity set-package-networking-enabled true`).
  - Restores **both** `READ_PHONE_STATE` (`allow`) and `READ_DEVICE_IDENTIFIERS` (`default`) on `com.android.htmlviewer`, restores `com.miui.carlink` if flagged or requested, and restores `secure`/`global`/`system` settings from backup.
