#!/system/bin/sh
# Step 1: Read-Only Android Privacy & Telemetry Leakage Audit Script
# Supports both Root (su -c) and Standard ADB shell.

HAS_ROOT=0
if [ "$(id -u)" = "0" ]; then
    HAS_ROOT=1
elif su -c id >/dev/null 2>&1; then
    HAS_ROOT=2
fi

run_priv() {
    if [ "$HAS_ROOT" = "1" ]; then
        sh -c "$1"
    elif [ "$HAS_ROOT" = "2" ]; then
        su -c "$1"
    else
        return 1
    fi
}

get_users() {
    _users=$(pm list users 2>/dev/null | sed -n 's/.*UserInfo{\([0-9][0-9]*\):.*/\1/p' | tr '\n' ' ' | sed 's/[[:space:]]*$//')
    if [ -z "$_users" ]; then
        echo "0"
    else
        echo "$_users"
    fi
}

ACTIVE_USERS="$(get_users)"

echo "=== [1/10] DEVICE, USERS & PRIVILEGE OVERVIEW ==="
echo "Brand/Model  : $(getprop ro.product.brand) / $(getprop ro.product.model) ($(getprop ro.product.name))"
echo "ROM Version  : $(getprop ro.build.version.incremental) (Android $(getprop ro.build.version.release))"
echo "Active Users : $ACTIVE_USERS"
echo "Shell UID    : $(id)"
echo "Root Status  : HAS_ROOT=$HAS_ROOT (0=ADB-only, 1=Root-shell, 2=su-available)"

echo "=== [2/10] TARGET PROBE, TELEMETRY & AD PACKAGES (ALL USERS) ==="
PKG_REGEX="systemhelper|dmreg|registration|guardprovider|onetrack|analytics|systemAdSolution|msa\.global|catchlog|daemon|bugreport|uireporter|misight|aiasst|securitycenter|securityadd|virtualsim|vsimcore|redteamobile|regservice|oplus\.dm|oplus\.olc|postmanservice|onetrace|opos\.ads|vivo\.dm|vivo\.abe|vivo\.epm|iqoo\.logsystem|statistics\.rom|logkit|obrain|carlink|htmlviewer"
pm list packages -f -u 2>/dev/null | grep -E "$PKG_REGEX" | grep -v "qualcomm\.qti"
for u in $ACTIVE_USERS; do
    echo "--- Currently Disabled Packages (User $u) ---"
    pm list packages -d --user "$u" 2>/dev/null
done

echo "=== [3/10] ACTIVE TARGET PROCESSES ==="
PROC_REGEX="systemhelper|guardprovider|analytics|catchlog|misight|miui\.daemon|bugreport|uireporter|onetrack|dmreg|systemAdSolution|msa\.global|statistics|logkit|regservice|oplus\.olc|postmanservice|carlink|htmlviewer"
ps -A 2>/dev/null | grep -E "$PROC_REGEX" | grep -Ev "qualcomm\.qti|vendor\.xiaomi\.hardware\.misight"

echo "=== [4/10] WAKEUP ALARMS & SYSTEMHELPER EXPORTED SURFACE ==="
dumpsys alarm 2>/dev/null | grep -E "systemhelper|guardprovider|miui\.analytics|xiaomi\.analytics|oplus\.statistics|nearme\.statistics|onetrack|dmreg|systemAdSolution|msa\.global|WakeupService|GetSignalInfoReceiver|SignalInfoRegisterReceiver|AppInfoRegisterReceiver"
if pm path com.mobiletools.systemhelper >/dev/null 2>&1; then
    echo "--- com.mobiletools.systemhelper exported components ---"
    dumpsys package com.mobiletools.systemhelper 2>/dev/null | grep -E "Service|Receiver|exported=true" | head -n 20
fi

echo "=== [5/10] THIRD-PARTY APPS GRANTED ACCESS_XSOF / FRAUD DETECTION ==="
dumpsys package 2>/dev/null | awk '
/^[[:space:]]*Package \[/ { pkg=$0; printed=0 }
/ACCESS_XSOF:|ACCESS_XSOF_FRAUD_DETECTION:/ {
    if (pkg != "" && !printed) { print pkg; printed=1 }
    print
}
'

echo "=== [6/10] SECURITYCENTER ACTIVE SERVICES & PROVIDERS ==="
dumpsys activity services com.miui.securitycenter 2>/dev/null | grep "ServiceRecord{"

echo "=== [7/10] SYSTEM SETTINGS, PRIVATE DNS & FIREWALL POSTURE ==="
for k in upload_apk_enable cloud_antispam fraud_num_state fraud_num_state_sim_2 sec_pc_config_scenario_policies_open upload_log_pref upload_debug_log_pref FBO_UPLOAD_LIST; do
    echo "secure.$k=$(settings get secure "$k" 2>/dev/null)"
done
for k in upload_apk_enable FBO_UPLOAD_LIST private_dns_mode private_dns_specifier; do
    echo "global.$k=$(settings get global "$k" 2>/dev/null)"
done
echo "system.virus_scan_install=$(settings get system virus_scan_install 2>/dev/null)"
echo "--- Active TUN Interfaces ---"
ip addr 2>/dev/null | grep -E "tun[0-9]" || echo "None"
echo "--- Connectivity / Chain 3 Summary ---"
echo "chain3=$(cmd connectivity get-chain3-enabled 2>/dev/null || echo unavailable)"

echo "=== [8/10] HTMLVIEWER & OPTIONAL CARWITH TELEMETRY CHECK ==="
echo "--- com.android.htmlviewer AppOps ---"
cmd appops get com.android.htmlviewer 2>/dev/null | grep -E "READ_PHONE_STATE|READ_DEVICE_IDENTIFIERS|Uid mode:"
if [ "$HAS_ROOT" != "0" ]; then
    run_priv "ls -la /data/data/com.android.htmlviewer/databases/ /data/user_de/0/com.android.htmlviewer/databases/ 2>/dev/null"
    run_priv "ls -la /data/data/com.android.htmlviewer/files/perf/ 2>/dev/null"
fi
if pm list packages -u com.miui.carlink 2>/dev/null | grep -q "com\.miui\.carlink"; then
    echo "--- Optional CarWith (com.miui.carlink) ---"
    pm list packages -d com.miui.carlink 2>/dev/null
    ps -A 2>/dev/null | grep "carlink" || echo "No active carlink process"
    cmd appops get com.miui.carlink 2>/dev/null | grep -E "READ_PHONE_STATE|READ_DEVICE_IDENTIFIERS|Uid mode:"
    if [ "$HAS_ROOT" != "0" ]; then
        run_priv "ls -la /data/data/com.miui.carlink/databases/ 2>/dev/null"
    fi
fi

echo "=== [9/10] ROOT-LEVEL DATABASE, XSOF CALLER & FIREWALL INSPECTION ==="
if [ "$HAS_ROOT" != "0" ]; then
    echo "--- /data/misc/user/0/securitycenter/ ---"
    run_priv "ls -laZ /data/misc/user/0/securitycenter/ 2>/dev/null"
    run_priv "if [ -f /data/misc/user/0/securitycenter/fraud_detection_data.db ]; then cp /data/misc/user/0/securitycenter/fraud_detection_data.db /data/local/tmp/audit_fd_copy.db && chmod 644 /data/local/tmp/audit_fd_copy.db && echo 'Copied fraud_detection_data.db to /data/local/tmp/audit_fd_copy.db (inspect locally with: python scripts/inspect_fraud_db.py audit_fd_copy.db)'; fi"
    echo "--- Leaked copies of fraud_detection_data.db on storage ---"
    run_priv "find /data/media/0 -name '*fraud_detection*' 2>/dev/null"
    echo "--- XSOF Active Callers (xsof_authority_preferences.xml) ---"
    run_priv "cat /data/data/com.miui.securitycenter/shared_prefs/xsof_authority_preferences.xml 2>/dev/null || echo 'None'"
    echo "--- Carrier Probe Databases (com.mobiletools.systemhelper) ---"
    run_priv "ls -la /data/data/com.mobiletools.systemhelper/databases/ 2>/dev/null"
    echo "--- GuardProvider Databases (com.miui.guardprovider) ---"
    run_priv "ls -la /data/data/com.miui.guardprovider/databases/ 2>/dev/null"
    echo "--- SecurityCenter Databases (com.miui.securitycenter) ---"
    run_priv "ls -la /data/data/com.miui.securitycenter/databases/ 2>/dev/null"
    echo "--- Existing Boot Scripts & Firewall ---"
    run_priv "ls -la /data/adb/service.d/ 2>/dev/null"
    run_priv "iptables -w 5 -S PRIVACY_GUARD 2>/dev/null | head -n 20"
    run_priv "ip6tables -w 5 -S PRIVACY_GUARD 2>/dev/null | head -n 20"
else
    echo "Root not available; skipping /data/misc and /data/data database inspection."
    find /sdcard -name "*fraud_detection*" 2>/dev/null
fi

echo "=== [10/10] MOUNT TABLE CHECK (/system/etc/hosts) ==="
grep "/system/etc/hosts" /proc/mounts || echo "CLEAN: Zero hosts mount in /proc/mounts"
echo "=== AUDIT COMPLETE ==="
