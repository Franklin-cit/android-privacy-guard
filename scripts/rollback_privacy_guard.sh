#!/system/bin/sh
# 1-Click Full Rollback Script for Android Privacy Guard
# Restores packages, SecurityCenter sub-components, firewall rules (iptables & Chain 3),
# HTMLViewer permissions, optional CarWith state, and backed-up databases/settings.
#
# Options:
#   --dry-run          Print planned mutations without modifying device state
#   --restore-carlink  Explicitly restore com.miui.carlink even if flag file is absent

DRY_RUN="${DRY_RUN:-0}"
RESTORE_CARLINK="${RESTORE_CARLINK:-0}"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            ;;
        --restore-carlink)
            RESTORE_CARLINK=1
            ;;
        -h|--help)
            echo "Usage: sh rollback_privacy_guard.sh [--dry-run] [--restore-carlink]"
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
    if [ "$DRY_RUN" = "1" ]; then
        printf '[DRY-RUN priv] %s\n' "$1"
        return 0
    fi
    if [ "$HAS_ROOT" = "1" ]; then
        sh -c "$1"
    elif [ "$HAS_ROOT" = "2" ]; then
        su -c "$1"
    else
        return 1
    fi
}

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

echo "=== [1/5] REMOVING BOOT SCRIPT & KERNEL FIREWALL RULES ==="
if [ "$HAS_ROOT" != "0" ]; then
    run_priv "
        rm -f /data/adb/service.d/99_privacy_guard.sh /data/local/tmp/99_privacy_guard.sh
        rm -f /data/adb/fd_clean_template.db /data/local/tmp/fd_clean_template.db
        if grep -q '/system/etc/hosts' /proc/mounts; then
            umount -l /system/etc/hosts 2>/dev/null
        fi
        for IPT in iptables ip6tables; do
            \$IPT -w 5 -D OUTPUT -j PRIVACY_GUARD 2>/dev/null
            \$IPT -w 5 -F PRIVACY_GUARD 2>/dev/null
            \$IPT -w 5 -X PRIVACY_GUARD 2>/dev/null
        done
    "
fi

echo "=== [2/5] RESTORING ORIGINAL 72H DATABASE (IF BACKED UP) ==="
if [ "$HAS_ROOT" != "0" ]; then
    run_priv '
        for bak in /data/adb/privacy_guard_backup/fraud_detection_data.db.bak /data/local/tmp/privacy_guard_backup/fraud_detection_data.db.bak; do
            if [ -f "$bak" ]; then
                cp -p "$bak" /data/misc/user/0/securitycenter/fraud_detection_data.db
                chown system:system /data/misc/user/0/securitycenter/fraud_detection_data.db 2>/dev/null
                chmod 660 /data/misc/user/0/securitycenter/fraud_detection_data.db 2>/dev/null
                restorecon /data/misc/user/0/securitycenter/fraud_detection_data.db 2>/dev/null
                echo "Restored original fraud_detection_data.db from $bak"
                break
            fi
        done
    '
fi

echo "=== [3/5] RE-ENABLING SECURITYCENTER SUB-COMPONENTS ==="
SEC_COMPONENTS="
com.miui.securitycenter/com.xiaomi.security.xsof.XSOFProvider
com.miui.securitycenter/com.xiaomi.security.xsof.frauddetection.provider.FraudDetectionProvider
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
if [ "$HAS_ROOT" != "0" ]; then
    for comp in $SEC_COMPONENTS; do
        for u in $ACTIVE_USERS; do
            run_priv "pm enable --user $u $comp 2>/dev/null"
        done
    done
fi

echo "=== [4/5] RE-INSTALLING, RE-ENABLING PACKAGES & RESTORING HTMLVIEWER / CHAIN 3 ==="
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
com.miui.securityadd
com.nearme.statistics.rom
com.oplus.statistics.rom
com.oplus.logkit
com.coloros.regservice
com.oplus.dm
com.oppo.ctautoregist
com.oplus.olc
com.oplus.postmanservice
com.oplus.onetrace
com.opos.ads
com.oplus.obrain
com.vivo.epm
com.vivo.dm
com.vivo.regservice
com.vivo.abe
com.bbk.iqoo.logsystem
com.hihonor.regservice
com.huawei.regservice
"
for pkg in $TARGET_PKGS; do
    if pkg_exists "$pkg"; then
        for u in $ACTIVE_USERS; do
            run_cmd cmd package install-existing --user "$u" "$pkg" 2>/dev/null
            run_cmd pm enable --user "$u" "$pkg" 2>/dev/null
        done
        run_cmd cmd appops set "$pkg" RUN_IN_BACKGROUND allow 2>/dev/null
        run_cmd cmd appops set "$pkg" RUN_ANY_IN_BACKGROUND allow 2>/dev/null
        run_cmd cmd appops set "$pkg" WAKE_LOCK allow 2>/dev/null
        run_cmd cmd connectivity set-package-networking-enabled true "$pkg" 2>/dev/null
    fi
done

for cfile in /data/adb/privacy_guard_backup/chain3_blocked_pkgs.txt /data/local/tmp/privacy_guard_backup/chain3_blocked_pkgs.txt /data/local/tmp/privacy_guard_adb_backup/chain3_blocked_pkgs.txt; do
    if [ -f "$cfile" ]; then
        while IFS= read -r cpkg; do
            if [ -n "$cpkg" ]; then
                run_cmd cmd connectivity set-package-networking-enabled true "$cpkg" 2>/dev/null
            fi
        done < "$cfile"
    fi
done

# Restore optional CarWith (com.miui.carlink) if flagged or explicitly requested
for flag in /data/adb/privacy_guard_backup/carlink_disabled.flag /data/local/tmp/privacy_guard_backup/carlink_disabled.flag /data/local/tmp/privacy_guard_adb_backup/carlink_disabled.flag; do
    if [ -f "$flag" ]; then
        RESTORE_CARLINK=1
        run_cmd rm -f "$flag" 2>/dev/null
    fi
done
if [ "$RESTORE_CARLINK" = "1" ] && pkg_exists com.miui.carlink; then
    for u in $ACTIVE_USERS; do
        run_cmd cmd package install-existing --user "$u" com.miui.carlink 2>/dev/null
        run_cmd pm enable --user "$u" com.miui.carlink 2>/dev/null
    done
    run_cmd cmd appops set --user 0 com.miui.carlink READ_PHONE_STATE default 2>/dev/null
    run_cmd cmd appops set --user 0 com.miui.carlink READ_DEVICE_IDENTIFIERS default 2>/dev/null
fi

# Restore both READ_PHONE_STATE and READ_DEVICE_IDENTIFIERS on HTMLViewer
if pkg_exists com.android.htmlviewer; then
    run_cmd pm grant --user 0 com.android.htmlviewer android.permission.READ_PHONE_STATE 2>/dev/null
    run_cmd cmd appops set --user 0 --uid com.android.htmlviewer READ_PHONE_STATE allow 2>/dev/null
    run_cmd cmd appops set --user 0 com.android.htmlviewer READ_PHONE_STATE allow 2>/dev/null
    run_cmd cmd appops set --user 0 --uid com.android.htmlviewer READ_DEVICE_IDENTIFIERS default 2>/dev/null
    run_cmd cmd appops set --user 0 com.android.htmlviewer READ_DEVICE_IDENTIFIERS default 2>/dev/null
fi

echo "=== [5/5] RESTORING SYSTEM SETTINGS FROM BACKUP ==="
restore_kv_file() {
    _ns="$1"
    _file="$2"
    if [ -f "$_file" ]; then
        while IFS='=' read -r k v; do
            if [ -n "$k" ] && [ "$v" != "null" ]; then
                run_cmd settings put "$_ns" "$k" "$v" 2>/dev/null
            fi
        done < "$_file"
        echo "Restored $_ns settings from $_file"
    fi
}

for bdir in /data/adb/privacy_guard_backup /data/local/tmp/privacy_guard_backup /data/local/tmp/privacy_guard_adb_backup; do
    if [ -f "$bdir/backup_created.flag" ] || [ -f "$bdir/settings_secure.txt" ]; then
        restore_kv_file secure "$bdir/settings_secure.txt"
        restore_kv_file global "$bdir/settings_global.txt"
        restore_kv_file system "$bdir/settings_system.txt"
        break
    fi
done

echo "=== ROLLBACK COMPLETE (REBOOT RECOMMENDED FOR CLEAN STATE) ==="
