#!/system/bin/sh
# Step 2 (Standard ADB Non-Root Path): Conservative Privacy Remediation
# Works with standard ADB shell (uid=2000) without Root.
# Includes Android 11+ native BPF Chain 3 per-app firewall (ShizuWall pattern)
# and multi-OEM probe/telemetry coverage (Xiaomi CN+Global, ColorOS, OriginOS, MagicOS).
#
# Options:
#   --dry-run          Print planned mutations without modifying device state
#   --disable-carlink  Also disable optional CarWith (com.miui.carlink)
#   --no-chain3        Skip Android Chain 3 BPF per-app networking blocks

DRY_RUN="${DRY_RUN:-0}"
DISABLE_CARLINK="${DISABLE_CARLINK:-0}"
USE_CHAIN3="${USE_CHAIN3:-1}"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            ;;
        --disable-carlink)
            DISABLE_CARLINK=1
            ;;
        --no-chain3)
            USE_CHAIN3=0
            ;;
        -h|--help)
            echo "Usage: sh apply_adb_remediation.sh [--dry-run] [--disable-carlink] [--no-chain3]"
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
BACKUP_DIR="/data/local/tmp/privacy_guard_adb_backup"

echo "=== [1/5] BACKING UP PRE-EXECUTION STATE TO $BACKUP_DIR (DRY_RUN=$DRY_RUN) ==="
if [ "$DRY_RUN" = "1" ]; then
    echo "[DRY-RUN] Would save disabled package lists (users: $ACTIVE_USERS) and settings to $BACKUP_DIR"
else
    mkdir -p "$BACKUP_DIR"
    if [ ! -f "$BACKUP_DIR/backup_created.flag" ]; then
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
        : > "$BACKUP_DIR/chain3_blocked_pkgs.txt"
        date > "$BACKUP_DIR/backup_created.flag"
        echo "Backup saved to $BACKUP_DIR"
    else
        echo "Existing initial backup found in $BACKUP_DIR (preserving original state)"
    fi
fi

echo "=== [2/5] DISABLING & UNINSTALLING REMOVABLE PROBES & TELEMETRY (USERS: $ACTIVE_USERS) ==="
# Note: Core packages (com.miui.securitycenter, com.miui.securitycore, com.xiaomi.xmsf,
# com.xiaomi.finddevice, com.android.htmlviewer, com.qualcomm.qti.poweroffalarm)
# are strictly excluded to guarantee 0% risk of bootloop or app crashes.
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
        echo "Processing $pkg ..."
        run_cmd am force-stop "$pkg" 2>/dev/null
        run_cmd cmd appops set "$pkg" RUN_IN_BACKGROUND ignore 2>/dev/null
        run_cmd cmd appops set "$pkg" RUN_ANY_IN_BACKGROUND ignore 2>/dev/null
        run_cmd cmd appops set "$pkg" WAKE_LOCK ignore 2>/dev/null
        for u in $ACTIVE_USERS; do
            run_cmd pm clear --user "$u" "$pkg" 2>/dev/null
            run_cmd pm disable-user --user "$u" "$pkg" 2>/dev/null
            run_cmd pm uninstall -k --user "$u" "$pkg" 2>/dev/null
        done
    fi
done

# Restrict background activity of securityadd without removing widgets
if pkg_exists com.miui.securityadd; then
    run_cmd cmd appops set com.miui.securityadd RUN_IN_BACKGROUND ignore 2>/dev/null
    run_cmd cmd appops set com.miui.securityadd RUN_ANY_IN_BACKGROUND ignore 2>/dev/null
    run_cmd cmd appops set com.miui.securityadd WAKE_LOCK ignore 2>/dev/null
fi

# Revoke identifier permissions on HTMLViewer while preserving its cloud control service
if pkg_exists com.android.htmlviewer; then
    run_cmd pm revoke --user 0 com.android.htmlviewer android.permission.READ_PHONE_STATE 2>/dev/null
    run_cmd cmd appops set --user 0 --uid com.android.htmlviewer READ_PHONE_STATE ignore 2>/dev/null
    run_cmd cmd appops set --user 0 com.android.htmlviewer READ_PHONE_STATE ignore 2>/dev/null
    run_cmd cmd appops set --user 0 --uid com.android.htmlviewer READ_DEVICE_IDENTIFIERS ignore 2>/dev/null
    run_cmd cmd appops set --user 0 com.android.htmlviewer READ_DEVICE_IDENTIFIERS ignore 2>/dev/null
fi

if [ "$DISABLE_CARLINK" = "1" ] && pkg_exists com.miui.carlink; then
    echo "--- Optional CarWith (com.miui.carlink) decoupling enabled ---"
    run_cmd am force-stop com.miui.carlink 2>/dev/null
    for u in $ACTIVE_USERS; do
        run_cmd pm disable-user --user "$u" com.miui.carlink 2>/dev/null
    done
    run_cmd cmd appops set --user 0 com.miui.carlink READ_PHONE_STATE ignore 2>/dev/null
    run_cmd cmd appops set --user 0 com.miui.carlink READ_DEVICE_IDENTIFIERS ignore 2>/dev/null
    if [ "$DRY_RUN" = "0" ]; then
        date > "$BACKUP_DIR/carlink_disabled.flag"
    fi
fi

echo "=== [3/5] ENABLING ANDROID NATIVE BPF CHAIN 3 FIREWALL ==="
if [ "$USE_CHAIN3" = "1" ]; then
    run_cmd cmd connectivity set-chain3-enabled true 2>/dev/null
    for pkg in $TARGET_PKGS com.miui.securityadd; do
        if pkg_exists "$pkg"; then
            uid=$(dumpsys package "$pkg" 2>/dev/null | sed -n -e 's/.*userId=\([0-9][0-9]*\).*/\1/p' -e 's/.*appId=\([0-9][0-9]*\).*/\1/p' | head -n 1)
            case "$uid" in
                ''|*[!0-9]*) uid="" ;;
            esac
            # Never block uid <= 10000 (e.g., uid=1000 android.uid.system)
            if [ -n "$uid" ] && [ "$uid" -gt 10000 ]; then
                run_cmd cmd connectivity set-package-networking-enabled false "$pkg" 2>/dev/null
                if [ "$DRY_RUN" = "0" ] && ! grep -qx "$pkg" "$BACKUP_DIR/chain3_blocked_pkgs.txt" 2>/dev/null; then
                    echo "$pkg" >> "$BACKUP_DIR/chain3_blocked_pkgs.txt"
                fi
            fi
        fi
    done
    echo "NOTE: Android resets Chain 3 BPF rules after reboot without Root."
    echo "      Import rules/generated/clash_mihomo.yaml, singbox_ruleset.json, or adguard_filter.txt"
    echo "      into your VPN/DNS app (FlClash, Sing-box, AdGuard, NextDNS) for persistent domain blocking."
else
    echo "Skipped Chain 3 BPF firewall (--no-chain3)."
fi

echo "=== [4/5] HARDENING ACCESSIBLE SYSTEM SETTINGS & CLEANING SDCARD COPIES ==="
run_cmd settings put secure upload_apk_enable 0 2>/dev/null
run_cmd settings put global upload_apk_enable 0 2>/dev/null
run_cmd settings put secure cloud_antispam 0 2>/dev/null
run_cmd settings put secure fraud_num_state 0 2>/dev/null
run_cmd settings put secure fraud_num_state_sim_2 0 2>/dev/null
run_cmd settings put secure sec_pc_config_scenario_policies_open 0 2>/dev/null
run_cmd settings put secure upload_log_pref 0 2>/dev/null
run_cmd settings put secure upload_debug_log_pref 0 2>/dev/null
run_cmd settings put global FBO_UPLOAD_LIST "[]" 2>/dev/null
run_cmd settings put secure FBO_UPLOAD_LIST "[]" 2>/dev/null

run_cmd find /sdcard -name "*fraud_detection_data.db*" -delete 2>/dev/null

echo "=== [5/5] VERIFYING ACTIVE PROCESSES ==="
ps -A 2>/dev/null | grep -E "systemhelper|guardprovider|analytics|catchlog|misight|miui\.daemon|bugreport|uireporter|onetrack|dmreg|systemAdSolution|msa\.global|regservice|oplus\.olc|postmanservice" | grep -Ev "qualcomm\.qti|vendor\.xiaomi\.hardware\.misight"
echo "=== ADB REMEDIATION COMPLETE ==="
