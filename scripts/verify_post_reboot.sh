#!/system/bin/sh
# Step 3: Post-Reboot Persistence, CPU Usage & Zero-Crash Verification Script
# Supports both Root (su -c) and Standard ADB shell.
#
# Options:
#   --no-wait    Skip waiting for boot settle sleep (for post-OTA or post-app-update checks)

NO_WAIT=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --no-wait)
            NO_WAIT=1
            ;;
        -h|--help)
            echo "Usage: sh verify_post_reboot.sh [--no-wait]"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
    shift
done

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

if [ "$NO_WAIT" = "0" ]; then
    echo "Waiting for sys.boot_completed=1..."
    while [ "$(getprop sys.boot_completed)" != "1" ]; do
        sleep 2
    done
    echo "Boot completed! Waiting 8 seconds for post-boot scripts (service.d / XSpace) to settle..."
    sleep 8
fi

echo "=== [1/8] UPTIME & BOOT VERIFICATION ==="
uptime
echo "sys.boot_completed=$(getprop sys.boot_completed)"

echo "=== [2/8] TARGET PROCESSES CHECK (ALL USERS) ==="
ps -A 2>/dev/null | grep -E "systemhelper|guardprovider|analytics|catchlog|misight|miui\.daemon|bugreport|uireporter|onetrack|dmreg|systemAdSolution|msa\.global|regservice|oplus\.olc|postmanservice" | grep -Ev "qualcomm\.qti|vendor\.xiaomi\.hardware\.misight" || echo "CLEAN: Zero active probe/telemetry processes"

echo "=== [3/8] WAKEUP ALARMS CHECK ==="
dumpsys alarm 2>/dev/null | grep -E "systemhelper|guardprovider|miui\.analytics|xiaomi\.analytics|oplus\.statistics|nearme\.statistics|onetrack|dmreg|systemAdSolution|msa\.global|WakeupService|GetSignalInfoReceiver" || echo "CLEAN: Zero target wakeup alarms"

echo "=== [4/8] SECURITYCENTER SERVICES, TELEMETRY DBS & CPU USAGE CHECK ==="
dumpsys activity services com.miui.securitycenter 2>/dev/null | grep "ServiceRecord{"
top -b -n 1 2>/dev/null | grep "[s]ecuritycenter"
if [ "$HAS_ROOT" != "0" ]; then
    echo "--- SecurityCenter Internal Telemetry DB Check ---"
    run_priv '_out=$(ls -la /data/data/com.miui.securitycenter/databases/risky_app.db* /data/data/com.miui.securitycenter/databases/app_predict_data.db* /data/data/com.miui.securitycenter/databases/global_satisfaction_data.db* /data/data/com.miui.securitycenter/databases/month_report.db* /data/data/com.miui.securitycenter/databases/one_track_cloud* /data/data/com.miui.securitycenter/databases/onetrack* /data/data/com.miui.securitycenter/databases/universal_ot_monitor_db* /data/data/com.miui.securitycenter/databases/preload.db* 2>/dev/null); if [ -n "$_out" ]; then printf "%s\n" "$_out"; else echo "CLEAN: No regenerated SecurityCenter telemetry DBs"; fi'
fi

echo "=== [5/8] HTMLVIEWER CLOUD-CONTROL INTEGRITY & TELEMETRY CHECK ==="
cmd appops get com.android.htmlviewer 2>/dev/null | grep -E "READ_PHONE_STATE|READ_DEVICE_IDENTIFIERS|Uid mode:"
if [ "$HAS_ROOT" != "0" ]; then
    run_priv "ls -la /data/data/com.android.htmlviewer/databases/cloud_all_data.db /data/user_de/0/com.android.htmlviewer/databases/cloud_all_data.db 2>/dev/null"
    run_priv '_out=$(ls -la /data/data/com.android.htmlviewer/databases/onetrack* /data/user_de/0/com.android.htmlviewer/databases/onetrack* /data/data/com.android.htmlviewer/databases/one_track_cloud* /data/user_de/0/com.android.htmlviewer/databases/one_track_cloud* /data/data/com.android.htmlviewer/databases/universal_ot_monitor_db* /data/user_de/0/com.android.htmlviewer/databases/universal_ot_monitor_db* /data/data/com.android.htmlviewer/files/perf/* 2>/dev/null); if [ -n "$_out" ]; then printf "%s\n" "$_out"; else echo "CLEAN: No HTMLViewer telemetry residue"; fi'
fi

echo "=== [6/8] SYSTEM SETTINGS PERSISTENCE CHECK ==="
for k in upload_apk_enable cloud_antispam fraud_num_state fraud_num_state_sim_2 sec_pc_config_scenario_policies_open upload_log_pref upload_debug_log_pref; do
    echo "secure.$k=$(settings get secure "$k" 2>/dev/null)"
done
echo "global.upload_apk_enable=$(settings get global upload_apk_enable 2>/dev/null)"
echo "global.FBO_UPLOAD_LIST=$(settings get global FBO_UPLOAD_LIST 2>/dev/null)"
echo "system.virus_scan_install=$(settings get system virus_scan_install 2>/dev/null)"

echo "=== [7/8] FIREWALL (PRIVACY_GUARD / CHAIN 3), MOUNT TABLE & 72H DB PERSISTENCE ==="
grep "/system/etc/hosts" /proc/mounts || echo "CLEAN: Zero hosts mount in /proc/mounts"
echo "Chain 3 BPF firewall: $(cmd connectivity get-chain3-enabled 2>/dev/null || echo unavailable)"
if [ "$HAS_ROOT" != "0" ]; then
    echo "IPv4 PRIVACY_GUARD rules: $(run_priv 'iptables -w 5 -S PRIVACY_GUARD 2>/dev/null | wc -l')"
    echo "IPv6 PRIVACY_GUARD rules: $(run_priv 'ip6tables -w 5 -S PRIVACY_GUARD 2>/dev/null | wc -l')"
    run_priv "iptables -w 5 -S OUTPUT 2>/dev/null | head -n 5"
    run_priv "ls -laZ /data/misc/user/0/securitycenter/fraud_detection_data.db 2>/dev/null"
    run_priv "if [ -f /data/misc/user/0/securitycenter/fraud_detection_data.db ]; then cp /data/misc/user/0/securitycenter/fraud_detection_data.db /data/local/tmp/verify_fd_post_reboot.db && chmod 644 /data/local/tmp/verify_fd_post_reboot.db && echo 'Pulled copy ready: /data/local/tmp/verify_fd_post_reboot.db (verify via: python scripts/inspect_fraud_db.py verify_fd_post_reboot.db --verify-blackhole)'; fi"
fi

echo "=== [8/8] APPLICATION & SYSTEM CRASH LOG CHECK ==="
echo "(Note: a single early boot 'init SIGABRT' / 'crash_dump helper failed to exec' entry is benign under KernelSU)"
logcat -b crash -d -t 20
echo "=== POST-REBOOT VERIFICATION COMPLETE ==="
