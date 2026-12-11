#!/system/bin/sh
# Step 2 (Root / System Exploit Path): Conservative Zero-Crash, Zero-Mount, VPN-Safe Privacy Remediation
# Supports:
#   1. Permanent Root (KernelSU / Magisk / APatch)
#   2. Exploit-based Temporary Root shell (uid=0, even without `su` binary or with locked Bootloader)
#   3. Exploit-based `system` privilege shell (uid=1000)
#
# Options:
#   --dry-run            Print planned mutations without modifying device state
#   --disable-carlink    Also disable optional CarWith (com.miui.carlink) and clean its OneTrack DBs
#   --core-domains-only  Only block the 11 core telemetry domains (skip extended carrier DM / Global ROM domains)

DRY_RUN="${DRY_RUN:-0}"
DISABLE_CARLINK="${DISABLE_CARLINK:-0}"
EXTENDED_DOMAINS="${EXTENDED_DOMAINS:-1}"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            ;;
        --disable-carlink)
            DISABLE_CARLINK=1
            ;;
        --core-domains-only)
            EXTENDED_DOMAINS=0
            ;;
        -h|--help)
            echo "Usage: sh apply_root_remediation.sh [--dry-run] [--disable-carlink] [--core-domains-only]"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
    shift
done

run_cmd() {
    if [ "$DRY_RUN" = "1" ]; then
        printf '[DRY-RUN] %s\n' "$*"
    else
        "$@"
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

INSTALLED_PKGS="$(pm list packages -u 2>/dev/null)"
pkg_exists() {
    printf '%s\n' "$INSTALLED_PKGS" | grep -qx "package:$1"
}

ACTIVE_USERS="$(get_users)"
CUR_UID="$(id -u)"

HAS_PERSISTENT_ROOT_DIR=0
if [ "$CUR_UID" = "0" ]; then
    if [ "$DRY_RUN" = "1" ]; then
        if [ -w /data/adb ] || [ -d /data/adb/privacy_guard_backup ]; then
            HAS_PERSISTENT_ROOT_DIR=1
        fi
    elif mkdir -p /data/adb/privacy_guard_backup 2>/dev/null; then
        HAS_PERSISTENT_ROOT_DIR=1
        mkdir -p /data/adb/service.d 2>/dev/null
    fi
fi

if [ "$HAS_PERSISTENT_ROOT_DIR" = "1" ]; then
    BACKUP_DIR="/data/adb/privacy_guard_backup"
    TEMPLATE_DIR="/data/adb"
    BOOT_SCRIPT="/data/adb/service.d/99_privacy_guard.sh"
else
    BACKUP_DIR="/data/local/tmp/privacy_guard_backup"
    TEMPLATE_DIR="/data/local/tmp"
    BOOT_SCRIPT="/data/local/tmp/99_privacy_guard.sh"
    if [ "$DRY_RUN" = "0" ]; then
        mkdir -p "$BACKUP_DIR" 2>/dev/null
    fi
fi

echo "=== [1/7] BACKING UP PRE-EXECUTION STATE TO $BACKUP_DIR (UID=$CUR_UID, DRY_RUN=$DRY_RUN) ==="
if [ "$DRY_RUN" = "1" ]; then
    echo "[DRY-RUN] Would back up fraud_detection_data.db, disabled packages (users: $ACTIVE_USERS), and settings to $BACKUP_DIR"
elif [ ! -f "$BACKUP_DIR/backup_created.flag" ]; then
    if [ -f /data/misc/user/0/securitycenter/fraud_detection_data.db ]; then
        cp -p /data/misc/user/0/securitycenter/fraud_detection_data.db "$BACKUP_DIR/fraud_detection_data.db.bak"
    fi
    for u in $ACTIVE_USERS; do
        pm list packages -d --user "$u" > "$BACKUP_DIR/disabled_pkgs_u${u}.txt" 2>/dev/null
    done
    : > "$BACKUP_DIR/settings_secure.txt"
    for k in upload_apk_enable cloud_antispam fraud_num_state fraud_num_state_sim_2 sec_pc_config_scenario_policies_open upload_log_pref upload_debug_log_pref FBO_UPLOAD_LIST; do
        echo "$k=$(settings get secure "$k" 2>/dev/null)" >> "$BACKUP_DIR/settings_secure.txt"
    done
    : > "$BACKUP_DIR/settings_global.txt"
    for k in upload_apk_enable FBO_UPLOAD_LIST; do
        echo "$k=$(settings get global "$k" 2>/dev/null)" >> "$BACKUP_DIR/settings_global.txt"
    done
    : > "$BACKUP_DIR/settings_system.txt"
    echo "virus_scan_install=$(settings get system virus_scan_install 2>/dev/null)" >> "$BACKUP_DIR/settings_system.txt"
    date > "$BACKUP_DIR/backup_created.flag"
    echo "Backup saved to $BACKUP_DIR"
else
    echo "Existing initial backup found in $BACKUP_DIR (preserving original state)"
fi

echo "=== [2/7] DEPLOYING TRIGGER-PROTECTED 72H FRAUD DB ==="
if [ -f /data/local/tmp/fd_clean.db ]; then
    run_cmd cp /data/local/tmp/fd_clean.db "$TEMPLATE_DIR/fd_clean_template.db"
    run_cmd chmod 600 "$TEMPLATE_DIR/fd_clean_template.db" 2>/dev/null
    run_cmd chown root:root "$TEMPLATE_DIR/fd_clean_template.db" 2>/dev/null
    run_cmd rm -f /data/local/tmp/fd_clean.db
fi

if [ -f "$TEMPLATE_DIR/fd_clean_template.db" ] || [ -f /data/local/tmp/fd_clean.db ]; then
    run_cmd rm -f /data/misc/user/0/securitycenter/fraud_detection_data.db-journal
    run_cmd rm -f /data/misc/user/0/securitycenter/fraud_detection_data.db-wal
    run_cmd rm -f /data/misc/user/0/securitycenter/fraud_detection_data.db-shm
    run_cmd cp "$TEMPLATE_DIR/fd_clean_template.db" /data/misc/user/0/securitycenter/fraud_detection_data.db
    run_cmd chown system:system /data/misc/user/0/securitycenter/fraud_detection_data.db 2>/dev/null
    run_cmd chmod 660 /data/misc/user/0/securitycenter/fraud_detection_data.db 2>/dev/null
    run_cmd restorecon /data/misc/user/0/securitycenter/fraud_detection_data.db 2>/dev/null
fi

# Clean XSOF caller logs and any user-accessible copies on /sdcard
run_cmd rm -f /data/data/com.miui.securitycenter/shared_prefs/xsof_authority_preferences.xml
run_cmd rm -f /data/data/com.miui.securitycenter/shared_prefs/xsof_network_detector.xml
run_cmd find /data/media/0 -name "*fraud_detection_data.db*" -delete 2>/dev/null

echo "=== [3/7] CONFIGURING ZERO-CRASH XSOF SHELLS, COLLECTORS & HTMLVIEWER ==="
# Keep ContentProviders enabled so third-party apps get valid 0-row responses without exceptions
for u in $ACTIVE_USERS; do
    run_cmd pm enable --user "$u" com.miui.securitycenter/com.xiaomi.security.xsof.XSOFProvider 2>/dev/null
    run_cmd pm enable --user "$u" com.miui.securitycenter/com.xiaomi.security.xsof.frauddetection.provider.FraudDetectionProvider 2>/dev/null
done

SEC_COMPONENTS="
com.miui.securitycenter/com.xiaomi.security.xsof.frauddetection.service.MiFraudDetectionService
com.miui.securitycenter/com.xiaomi.security.xsof.MiSafetyDetectService
com.miui.securitycenter/com.miui.antifraud.AntiFraudReceiver
com.miui.securitycenter/com.miui.antivirus.service.GuardService
com.miui.securitycenter/com.miui.antivirus.service.DialogService
com.miui.securitycenter/com.miui.antivirus.receiver.UpdaterReceiver
com.miui.securitycenter/com.miui.securityscan.fileobserver.ImageProtectService
com.miui.securitycenter/com.miui.ai.service.OperationListCollectService
com.miui.securitycenter/com.miui.apppredict.service.AppPredictService
com.miui.securitycenter/com.miui.apppredict.service.AiService
com.miui.securitycenter/com.miui.analytics.AnalyticsService
"
for comp in $SEC_COMPONENTS; do
    for u in $ACTIVE_USERS; do
        run_cmd am stopservice --user "$u" "$comp" 2>/dev/null
        run_cmd pm disable --user "$u" "$comp" 2>/dev/null
    done
done

run_cmd rm -f /data/data/com.miui.securitycenter/databases/risky_app.db*
run_cmd rm -f /data/data/com.miui.securitycenter/databases/app_predict_data.db*
run_cmd rm -f /data/data/com.miui.securitycenter/databases/global_satisfaction_data.db*
run_cmd rm -f /data/data/com.miui.securitycenter/databases/month_report.db*
run_cmd rm -f /data/data/com.miui.securitycenter/databases/one_track_cloud*
run_cmd rm -f /data/data/com.miui.securitycenter/databases/onetrack*
run_cmd rm -f /data/data/com.miui.securitycenter/databases/universal_ot_monitor_db*
run_cmd rm -f /data/data/com.miui.securitycenter/databases/preload.db*

# Clean HTMLViewer (com.android.htmlviewer) OneTrack & MiPush telemetry while keeping cloud_all_data.db and global_search_result_database
if pkg_exists com.android.htmlviewer; then
    run_cmd pm revoke --user 0 com.android.htmlviewer android.permission.READ_PHONE_STATE 2>/dev/null
    run_cmd cmd appops set --user 0 --uid com.android.htmlviewer READ_PHONE_STATE ignore 2>/dev/null
    run_cmd cmd appops set --user 0 com.android.htmlviewer READ_PHONE_STATE ignore 2>/dev/null
    run_cmd cmd appops set --user 0 --uid com.android.htmlviewer READ_DEVICE_IDENTIFIERS ignore 2>/dev/null
    run_cmd cmd appops set --user 0 com.android.htmlviewer READ_DEVICE_IDENTIFIERS ignore 2>/dev/null
    run_cmd rm -f /data/data/com.android.htmlviewer/databases/onetrack* /data/user_de/0/com.android.htmlviewer/databases/onetrack*
    run_cmd rm -f /data/data/com.android.htmlviewer/databases/one_track_cloud* /data/user_de/0/com.android.htmlviewer/databases/one_track_cloud*
    run_cmd rm -f /data/data/com.android.htmlviewer/databases/universal_ot_monitor_db* /data/user_de/0/com.android.htmlviewer/databases/universal_ot_monitor_db*
    run_cmd rm -f /data/data/com.android.htmlviewer/shared_prefs/one_track_pref.xml /data/user_de/0/com.android.htmlviewer/shared_prefs/one_track_pref.xml
    run_cmd rm -f /data/data/com.android.htmlviewer/shared_prefs/sp_client_report_status.xml
    run_cmd rm -f /data/data/com.android.htmlviewer/shared_prefs/AwOriginVisitLoggerPrefs.xml
    run_cmd rm -rf /data/data/com.android.htmlviewer/files/perf/*
fi

if [ "$DISABLE_CARLINK" = "1" ] && pkg_exists com.miui.carlink; then
    echo "--- Optional CarWith (com.miui.carlink) decoupling enabled ---"
    for u in $ACTIVE_USERS; do
        run_cmd pm disable-user --user "$u" com.miui.carlink 2>/dev/null
    done
    run_cmd am force-stop com.miui.carlink 2>/dev/null
    run_cmd cmd appops set --user 0 com.miui.carlink READ_PHONE_STATE ignore 2>/dev/null
    run_cmd cmd appops set --user 0 com.miui.carlink READ_DEVICE_IDENTIFIERS ignore 2>/dev/null
    run_cmd rm -rf /data/data/com.miui.carlink/databases/onetrack* /data/data/com.miui.carlink/databases/one_track_cloud*
    run_cmd rm -f /data/data/com.miui.carlink/shared_prefs/one_track_pref.xml
    run_cmd rm -rf /data/data/com.miui.carlink/cache/* /data/data/com.miui.carlink/code_cache/*
    if [ "$DRY_RUN" = "0" ]; then
        date > "$BACKUP_DIR/carlink_disabled.flag"
    fi
fi

echo "=== [4/7] WIPING PROBE DATABASES & REMOVING TELEMETRY PACKAGES ==="
run_cmd rm -rf /data/data/com.mobiletools.systemhelper/databases/* 2>/dev/null
run_cmd rm -rf /data/user_de/0/com.mobiletools.systemhelper/databases/* 2>/dev/null
run_cmd rm -rf /data/data/com.miui.guardprovider/databases/* 2>/dev/null
run_cmd rm -rf /data/user_de/0/com.miui.guardprovider/databases/* 2>/dev/null

TARGET_PKGS="
com.mobiletools.systemhelper
com.miui.dmregservice
com.xiaomi.registration
com.miui.guardprovider
com.xiaomi.security.onetrack
com.miui.analytics
com.miui.systemAdSolution
com.miui.msa.global
com.bsp.catchlog
com.miui.daemon
com.miui.bugreport
com.miui.uireporter
com.miui.misightservice
"
for pkg in $TARGET_PKGS; do
    if pkg_exists "$pkg"; then
        if pm path "$pkg" 2>/dev/null | grep -q "^package:/data/app/"; then
            run_cmd pm uninstall-system-updates "$pkg" 2>/dev/null
        fi
        run_cmd am force-stop "$pkg" 2>/dev/null
        for u in $ACTIVE_USERS; do
            if pm list packages --user "$u" 2>/dev/null | grep -qx "package:$pkg"; then
                run_cmd pm clear --user "$u" "$pkg" 2>/dev/null
                run_cmd pm disable-user --user "$u" "$pkg" 2>/dev/null
                run_cmd pm uninstall -k --user "$u" "$pkg" 2>/dev/null
            fi
        done
    fi
done

run_cmd killall com.mobiletools.systemhelper com.miui.guardprovider com.xiaomi.security.onetrack com.miui.systemAdSolution com.miui.msa.global com.miui.daemon com.miui.analytics 2>/dev/null
run_cmd stop misight 2>/dev/null

echo "=== [5/7] HARDENING SYSTEM SETTINGS ==="
run_cmd settings put secure upload_apk_enable 0
run_cmd settings put global upload_apk_enable 0
run_cmd settings put system virus_scan_install 0
run_cmd settings put secure cloud_antispam 0
run_cmd settings put secure fraud_num_state 0
run_cmd settings put secure fraud_num_state_sim_2 0
run_cmd settings put secure sec_pc_config_scenario_policies_open 0
run_cmd settings put secure upload_log_pref 0
run_cmd settings put secure upload_debug_log_pref 0
run_cmd settings put global FBO_UPLOAD_LIST "[]"
run_cmd settings put secure FBO_UPLOAD_LIST "[]"

echo "=== [6/7] INSTALLING PERSISTENT ZERO-MOUNT STEALTH FIREWALL ($BOOT_SCRIPT) ==="
if [ "$DRY_RUN" = "1" ]; then
    echo "[DRY-RUN] Would write $BOOT_SCRIPT (TEMPLATE_DIR=$TEMPLATE_DIR, EXTENDED_DOMAINS=$EXTENDED_DOMAINS, DISABLE_CARLINK=$DISABLE_CARLINK)"
    echo "[DRY-RUN] Would apply PRIVACY_GUARD iptables/ip6tables rules and run $BOOT_SCRIPT --now"
else
    {
        printf '#!/system/bin/sh\n'
        printf 'TEMPLATE_DIR="%s"\n' "$TEMPLATE_DIR"
        printf 'EXTENDED_DOMAINS="%s"\n' "$EXTENDED_DOMAINS"
        printf 'DISABLE_CARLINK="%s"\n' "$DISABLE_CARLINK"
        cat << 'EOF'
if [ "${1:-}" != "--now" ]; then
    while [ "$(getprop sys.boot_completed)" != "1" ]; do
        sleep 2
    done
    sleep 5
fi

get_users() {
    _users=$(pm list users 2>/dev/null | sed -n 's/.*UserInfo{\([0-9][0-9]*\):.*/\1/p' | tr '\n' ' ' | sed 's/[[:space:]]*$//')
    if [ -z "$_users" ]; then
        echo "0"
    else
        echo "$_users"
    fi
}

ACTIVE_USERS="$(get_users)"

# 1. Ensure zero /system/etc/hosts bind-mount for 100% Zygisk Next compatibility
if grep -q "/system/etc/hosts" /proc/mounts; then
    umount -l /system/etc/hosts 2>/dev/null
fi
rm -f /data/adb/hosts_privacy

# 2. Ensure trigger-protected empty fraud_detection_data.db is in place
if [ -f "$TEMPLATE_DIR/fd_clean_template.db" ]; then
    rm -f /data/misc/user/0/securitycenter/fraud_detection_data.db-journal
    rm -f /data/misc/user/0/securitycenter/fraud_detection_data.db-wal
    rm -f /data/misc/user/0/securitycenter/fraud_detection_data.db-shm
    cp "$TEMPLATE_DIR/fd_clean_template.db" /data/misc/user/0/securitycenter/fraud_detection_data.db
    chown system:system /data/misc/user/0/securitycenter/fraud_detection_data.db 2>/dev/null
    chmod 660 /data/misc/user/0/securitycenter/fraud_detection_data.db 2>/dev/null
    restorecon /data/misc/user/0/securitycenter/fraud_detection_data.db 2>/dev/null
fi
rm -f /data/data/com.miui.securitycenter/shared_prefs/xsof_authority_preferences.xml
rm -f /data/data/com.miui.securitycenter/shared_prefs/xsof_network_detector.xml

# 3. Re-enforce SecurityCenter providers/collectors & clean internal OneTrack/report DBs on boot
for u in $ACTIVE_USERS; do
    pm enable --user "$u" com.miui.securitycenter/com.xiaomi.security.xsof.XSOFProvider 2>/dev/null
    pm enable --user "$u" com.miui.securitycenter/com.xiaomi.security.xsof.frauddetection.provider.FraudDetectionProvider 2>/dev/null
done

for comp in \
    com.miui.securitycenter/com.xiaomi.security.xsof.frauddetection.service.MiFraudDetectionService \
    com.miui.securitycenter/com.xiaomi.security.xsof.MiSafetyDetectService \
    com.miui.securitycenter/com.miui.antifraud.AntiFraudReceiver \
    com.miui.securitycenter/com.miui.antivirus.service.GuardService \
    com.miui.securitycenter/com.miui.antivirus.service.DialogService \
    com.miui.securitycenter/com.miui.antivirus.receiver.UpdaterReceiver \
    com.miui.securitycenter/com.miui.securityscan.fileobserver.ImageProtectService \
    com.miui.securitycenter/com.miui.ai.service.OperationListCollectService \
    com.miui.securitycenter/com.miui.apppredict.service.AppPredictService \
    com.miui.securitycenter/com.miui.apppredict.service.AiService \
    com.miui.securitycenter/com.miui.analytics.AnalyticsService; do
    for u in $ACTIVE_USERS; do
        am stopservice --user "$u" "$comp" 2>/dev/null
        pm disable --user "$u" "$comp" 2>/dev/null
    done
done

rm -f /data/data/com.miui.securitycenter/databases/risky_app.db*
rm -f /data/data/com.miui.securitycenter/databases/app_predict_data.db*
rm -f /data/data/com.miui.securitycenter/databases/global_satisfaction_data.db*
rm -f /data/data/com.miui.securitycenter/databases/month_report.db*
rm -f /data/data/com.miui.securitycenter/databases/one_track_cloud*
rm -f /data/data/com.miui.securitycenter/databases/onetrack*
rm -f /data/data/com.miui.securitycenter/databases/universal_ot_monitor_db*
rm -f /data/data/com.miui.securitycenter/databases/preload.db*

# 4. Clean up Dual-Apps / multi-user analytics re-seeded on boot & stop native daemons
for u in $ACTIVE_USERS; do
    pm disable-user --user "$u" com.miui.analytics 2>/dev/null
    pm uninstall -k --user "$u" com.miui.analytics 2>/dev/null
done
am force-stop com.miui.analytics 2>/dev/null
killall com.mobiletools.systemhelper com.miui.guardprovider com.xiaomi.security.onetrack com.miui.systemAdSolution com.miui.msa.global com.miui.daemon com.miui.analytics 2>/dev/null
stop misight 2>/dev/null

# 5. Build PRIVACY_GUARD chain in iptables and ip6tables (requires uid=0)
add_domain_block() {
    dom="$1"
    hex="$2"
    for IPT in iptables ip6tables; do
        $IPT -w 5 -A PRIVACY_GUARD -p udp --dport 53 -m string --algo bm --hex-string "$hex" -j DROP 2>/dev/null
        $IPT -w 5 -A PRIVACY_GUARD -p tcp --dport 53 -m string --algo bm --hex-string "$hex" -j REJECT 2>/dev/null
        $IPT -w 5 -A PRIVACY_GUARD -p tcp -m multiport --dports 80,443,8080,18080 -m string --algo bm --to 350 --string "$dom" -j REJECT --reject-with tcp-reset 2>/dev/null
    done
}

if [ "$(id -u)" = "0" ]; then
    for IPT in iptables ip6tables; do
        $IPT -w 5 -D OUTPUT -j PRIVACY_GUARD 2>/dev/null
        $IPT -w 5 -F PRIVACY_GUARD 2>/dev/null
        $IPT -w 5 -X PRIVACY_GUARD 2>/dev/null
        $IPT -w 5 -N PRIVACY_GUARD 2>/dev/null
        $IPT -w 5 -I OUTPUT 1 -j PRIVACY_GUARD 2>/dev/null
    done

    BLOCK_PKGS="com.mobiletools.systemhelper com.miui.dmregservice com.xiaomi.registration com.miui.guardprovider com.xiaomi.security.onetrack com.miui.analytics com.miui.systemAdSolution com.miui.msa.global com.bsp.catchlog com.miui.daemon com.miui.bugreport com.miui.uireporter com.miui.misightservice com.miui.securityadd"
    APPID_LIST=""
    cmd connectivity set-chain3-enabled true 2>/dev/null
    for pkg in $BLOCK_PKGS; do
        uid=$(awk -v p="$pkg" '$1 == p {print $2; exit}' /data/system/packages.list 2>/dev/null)
        case "$uid" in
            ''|*[!0-9]*) uid="" ;;
        esac
        # Never block uid <= 10000 (e.g. uid=1000 android.uid.system)
        if [ -n "$uid" ] && [ "$uid" -gt 10000 ]; then
            cmd connectivity set-package-networking-enabled false "$pkg" 2>/dev/null
            app_id=$((uid % 100000))
            case " $APPID_LIST " in
                *" $app_id "*) ;;
                *) APPID_LIST="$APPID_LIST $app_id" ;;
            esac
        fi
    done

    for app_id in $APPID_LIST; do
        for u in $ACTIVE_USERS; do
            user_uid=$((u * 100000 + app_id))
            for IPT in iptables ip6tables; do
                $IPT -w 5 -A PRIVACY_GUARD -m owner --uid-owner "$user_uid" -j REJECT 2>/dev/null
            done
        done
    done

    # Note: fraud-detection.engine.miui.com (NFC access card), eps.caict.ac.cn / gateway-papa.cloud.weizhi.com (110/120 emergency location),
    # and resolver.msg.xiaomi.net (MiPush) are intentionally NOT blocked.
    add_domain_block "flash.sec.miui.com"             "|05|flash|03|sec|04|miui|03|com|"
    add_domain_block "virus-engine.sec.miui.com"      "|0c|virus-engine|03|sec|04|miui|03|com|"
    add_domain_block "api.sec.miui.com"               "|03|api|03|sec|04|miui|03|com|"
    add_domain_block "notify.sec.miui.com"            "|06|notify|03|sec|04|miui|03|com|"
    add_domain_block "pwn.sec.miui.com"               "|03|pwn|03|sec|04|miui|03|com|"
    add_domain_block "detection-aigc.engine.miui.com" "|0e|detection-aigc|06|engine|04|miui|03|com|"
    add_domain_block "dm.wo.com.cn"                   "|02|dm|02|wo|03|com|02|cn|"
    add_domain_block "data.mistat.xiaomi.com"         "|04|data|06|mistat|06|xiaomi|03|com|"
    add_domain_block "tracking.miui.com"              "|08|tracking|04|miui|03|com|"
    add_domain_block "sdkconfig.ad.xiaomi.com"        "|09|sdkconfig|02|ad|06|xiaomi|03|com|"
    add_domain_block "beacon.qq.com"                  "|06|beacon|02|qq|03|com|"

    if [ "$EXTENDED_DOMAINS" = "1" ]; then
        add_domain_block "m.zzhc.vnet.cn"                 "|01|m|04|zzhc|04|vnet|02|cn|"
        add_domain_block "a.fxltsbl.com"                  "|01|a|07|fxltsbl|03|com|"
        add_domain_block "c.g.m.fxltsbl.com"              "|01|c|01|g|01|m|07|fxltsbl|03|com|"
        add_domain_block "avlyun.sec.miui.com"            "|06|avlyun|03|sec|04|miui|03|com|"
        add_domain_block "api.ad.xiaomi.com"              "|03|api|02|ad|06|xiaomi|03|com|"
        add_domain_block "data.mistat.intl.xiaomi.com"    "|04|data|06|mistat|04|intl|06|xiaomi|03|com|"
        add_domain_block "tracking.intl.miui.com"         "|08|tracking|04|intl|04|miui|03|com|"
        add_domain_block "sdkconfig.ad.intl.xiaomi.com"   "|09|sdkconfig|02|ad|04|intl|06|xiaomi|03|com|"
    fi
fi

# 6. Re-enforce hardened system settings
settings put secure upload_apk_enable 0
settings put global upload_apk_enable 0
settings put system virus_scan_install 0
settings put secure cloud_antispam 0
settings put secure sec_pc_config_scenario_policies_open 0
settings put secure fraud_num_state 0
settings put secure fraud_num_state_sim_2 0
settings put secure upload_log_pref 0
settings put secure upload_debug_log_pref 0
settings put global FBO_UPLOAD_LIST "[]"
settings put secure FBO_UPLOAD_LIST "[]"

# 7. Clean HTMLViewer (com.android.htmlviewer) OneTrack & MiPush telemetry while keeping cloud_all_data.db
cmd appops set --user 0 --uid com.android.htmlviewer READ_PHONE_STATE ignore >/dev/null 2>&1
cmd appops set --user 0 com.android.htmlviewer READ_PHONE_STATE ignore >/dev/null 2>&1
cmd appops set --user 0 --uid com.android.htmlviewer READ_DEVICE_IDENTIFIERS ignore >/dev/null 2>&1
cmd appops set --user 0 com.android.htmlviewer READ_DEVICE_IDENTIFIERS ignore >/dev/null 2>&1
rm -f /data/data/com.android.htmlviewer/databases/onetrack* /data/user_de/0/com.android.htmlviewer/databases/onetrack*
rm -f /data/data/com.android.htmlviewer/databases/one_track_cloud* /data/user_de/0/com.android.htmlviewer/databases/one_track_cloud*
rm -f /data/data/com.android.htmlviewer/databases/universal_ot_monitor_db* /data/user_de/0/com.android.htmlviewer/databases/universal_ot_monitor_db*
rm -f /data/data/com.android.htmlviewer/shared_prefs/one_track_pref.xml /data/user_de/0/com.android.htmlviewer/shared_prefs/one_track_pref.xml
rm -f /data/data/com.android.htmlviewer/shared_prefs/sp_client_report_status.xml
rm -f /data/data/com.android.htmlviewer/shared_prefs/AwOriginVisitLoggerPrefs.xml
rm -rf /data/data/com.android.htmlviewer/files/perf/*

# 8. Optional CarWith (com.miui.carlink) decoupling on boot
if [ "$DISABLE_CARLINK" = "1" ]; then
    for u in $ACTIVE_USERS; do
        pm disable-user --user "$u" com.miui.carlink >/dev/null 2>&1
    done
    am force-stop com.miui.carlink >/dev/null 2>&1
    cmd appops set --user 0 com.miui.carlink READ_PHONE_STATE ignore >/dev/null 2>&1
    cmd appops set --user 0 com.miui.carlink READ_DEVICE_IDENTIFIERS ignore >/dev/null 2>&1
    rm -rf /data/data/com.miui.carlink/databases/onetrack* /data/data/com.miui.carlink/databases/one_track_cloud*
    rm -f /data/data/com.miui.carlink/shared_prefs/one_track_pref.xml
fi
EOF
    } > "$BOOT_SCRIPT"

    chmod 755 "$BOOT_SCRIPT"
    chown root:root "$BOOT_SCRIPT" 2>/dev/null

    # Execute the script synchronously in --now mode to load firewall rules immediately
    sh "$BOOT_SCRIPT" --now
    killall com.miui.securitycenter.remote 2>/dev/null
    sleep 2
fi

if [ "$HAS_PERSISTENT_ROOT_DIR" = "0" ]; then
    echo "NOTE: Persistent /data/adb/service.d/ not available (Temporary Root or system shell)."
    echo "      SQLite triggers, component disables, and settings persist in /data across reboots."
    echo "      Import rules/generated/clash_mihomo.yaml or singbox_ruleset.json into your VPN client for post-reboot domain blocking."
fi

echo "=== [7/7] IMMEDIATE VERIFICATION ==="
ps -A 2>/dev/null | grep -E "systemhelper|guardprovider|analytics|catchlog|misight|miui\.daemon|bugreport|uireporter|onetrack|dmreg|systemAdSolution|msa\.global" | grep -Ev "qualcomm\.qti|vendor\.xiaomi\.hardware\.misight"
grep "/system/etc/hosts" /proc/mounts || echo "CLEAN: Zero hosts mount in /proc/mounts"
if [ "$CUR_UID" = "0" ]; then
    echo "IPv4 PRIVACY_GUARD rules: $(iptables -w 5 -S PRIVACY_GUARD 2>/dev/null | wc -l)"
    echo "IPv6 PRIVACY_GUARD rules: $(ip6tables -w 5 -S PRIVACY_GUARD 2>/dev/null | wc -l)"
fi
echo "=== ROOT REMEDIATION COMPLETE ==="
