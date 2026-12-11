#!/usr/bin/env python3
"""
Automated unit, ruleset-sync, syntax, and safety-invariant test suite for android-privacy-guard.
Uses Python standard library only.
"""
from __future__ import annotations

import copy
import json
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
RULES_DIR = REPO_ROOT / "rules"
GENERATED_DIR = RULES_DIR / "generated"

sys.path.insert(0, str(SCRIPTS_DIR))
import build_trigger_blackhole_db as db_builder  # noqa: E402
import generate_rules  # noqa: E402
import inspect_fraud_db  # noqa: E402


def find_posix_sh() -> str | None:
    """Locate POSIX sh executable across Linux/macOS and Git for Windows."""
    found = shutil.which("sh")
    if found:
        return found
    win_git_sh = Path(r"C:\Program Files\Git\bin\sh.exe")
    if win_git_sh.exists():
        return str(win_git_sh)
    return None


def create_populated_mock_fraud_db(db_path: Path, user_version: int = 3) -> None:
    """Create a realistic populated mock fraud_detection_data.db with synthetic PII."""
    conn = sqlite3.connect(db_path)
    try:
        cur = conn.cursor()
        cur.execute(f"PRAGMA user_version = {user_version}")
        for stmt in db_builder.SCHEMA_SQL:
            cur.execute(stmt)
        cur.execute("DELETE FROM android_metadata")
        cur.execute("INSERT INTO android_metadata VALUES ('zh_CN')")

        base_ms = 1700000000000
        cur.execute(
            "INSERT INTO install_app (pkg_name, app_name, source, version_code, md5, install_finish_time, app_tag_id, security_tag_id) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            ("com.secret.testpkg", "SecretApp", "com.secret.installer", 42, "abcdef0123456789", base_ms, 1, 0),
        )
        cur.execute(
            "INSERT INTO fraud_url (access_time, url_type) VALUES (?, ?)",
            (base_ms + 60_000, 2),
        )
        cur.execute(
            "INSERT INTO voip_record (voip_record_package_name, voip_record_start_time, voip_record_end_time, is_active, is_fraud_call, duration) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            ("com.secret.voip", base_ms, base_ms + 300_000, 1, 0, 300),
        )
        cur.execute(
            "INSERT INTO fraud_phone (call_start_time, call_end_time, is_fraud_call, tel_location, tel_number_md5, operator, is_chinese_number, is_virtual_operator, is_active, duration) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (base_ms, base_ms + 120_000, 0, "SecretCity", "deadbeef1234567890abcdef12345678", "TestCarrier", 1, 0, 1, 120),
        )
        cur.execute(
            "INSERT INTO airplane_mode (airplane_mode_on, airplane_mode_change_time) VALUES (?, ?)",
            (1, base_ms + 180_000),
        )
        cur.execute(
            "INSERT INTO call_forwarding (reason, enabled, timestamp) VALUES (?, ?, ?)",
            (0, 1, base_ms + 240_000),
        )
        # 80-hour span (> 72h retention threshold) in screen_share
        eighty_hours_ms = 80 * 3600 * 1000
        cur.execute(
            "INSERT INTO screen_share (screen_share_package_name, screen_share_start_time, screen_share_end_time, is_active, duration) "
            "VALUES (?, ?, ?, ?, ?)",
            ("com.secret.recorder", base_ms, base_ms + 60_000, 1, 60),
        )
        cur.execute(
            "INSERT INTO screen_share (screen_share_package_name, screen_share_start_time, screen_share_end_time, is_active, duration) "
            "VALUES (?, ?, ?, ?, ?)",
            ("com.secret.recorder", base_ms + eighty_hours_ms, base_ms + eighty_hours_ms + 60_000, 1, 60),
        )
        # 1-hour span in screenshot
        cur.execute("INSERT INTO screenshot (screenshort_time) VALUES (?)", (base_ms,))
        cur.execute("INSERT INTO screenshot (screenshort_time) VALUES (?)", (base_ms + 3600 * 1000,))
        conn.commit()
    finally:
        conn.close()


class TestBlackholeBuilderAndInspector(unittest.TestCase):
    def test_create_mode_and_trigger_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            dst = Path(tmpdir) / "created_blackhole.db"
            res = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "build_trigger_blackhole_db.py"), "--create", str(dst)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertTrue(dst.is_file())

            # Verify writes are silently ignored without SQLite exceptions
            conn = sqlite3.connect(dst)
            try:
                conn.execute("INSERT INTO screenshot (screenshort_time) VALUES (123456789)")
                conn.execute(
                    "INSERT INTO fraud_phone (call_start_time, call_end_time, is_fraud_call, tel_location, tel_number_md5, operator, is_chinese_number, is_virtual_operator, is_active, duration) "
                    "VALUES (1, 2, 0, 'x', 'y', 'z', 1, 0, 1, 1)"
                )
                conn.commit()
            finally:
                conn.close()

            verify = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "inspect_fraud_db.py"), str(dst), "--verify-blackhole"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(verify.returncode, 0, verify.stdout + verify.stderr)
            self.assertIn("Blackhole Status  : PASS", verify.stdout)

    def test_convert_populated_db_preserves_user_version_and_wipes_pii(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            src = Path(tmpdir) / "populated.db"
            dst = Path(tmpdir) / "blackhole.db"
            create_populated_mock_fraud_db(src, user_version=3)

            res = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "build_trigger_blackhole_db.py"), str(src), str(dst)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)

            report = inspect_fraud_db.inspect_database(dst)
            self.assertEqual(report["user_version"], 3)
            self.assertEqual(report["total_rows"], 0)
            self.assertEqual(report["trigger_count"], 16)
            self.assertTrue(report["blackhole_verified"])

            verify = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "inspect_fraud_db.py"), str(dst), "--verify-blackhole"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(verify.returncode, 0, verify.stdout + verify.stderr)

    def test_inspector_redacts_pii_detects_72h_and_fails_blackhole_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            src = Path(tmpdir) / "populated.db"
            create_populated_mock_fraud_db(src, user_version=1)

            pii_tokens = [
                "deadbeef1234567890abcdef12345678",
                "com.secret.testpkg",
                "SecretApp",
                "com.secret.installer",
                "abcdef0123456789",
                "SecretCity",
                "TestCarrier",
                "com.secret.voip",
                "com.secret.recorder",
            ]

            for extra_flag in ([], ["--json"]):
                proc = subprocess.run(
                    [sys.executable, str(SCRIPTS_DIR / "inspect_fraud_db.py"), str(src), *extra_flag],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                combined = proc.stdout + proc.stderr
                for token in pii_tokens:
                    self.assertNotIn(token, combined, f"PII token leaked in inspector output: {token}")

            json_proc = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "inspect_fraud_db.py"), str(src), "--json"],
                capture_output=True,
                text=True,
                check=True,
            )
            parsed = json.loads(json_proc.stdout)
            self.assertEqual(parsed["total_rows"], 10)
            self.assertTrue(parsed["tables"]["screen_share"]["exceeds_72h"])
            self.assertAlmostEqual(parsed["tables"]["screen_share"]["retention_span_hours"], 80.0, places=2)
            self.assertFalse(parsed["tables"]["screenshot"]["exceeds_72h"])
            self.assertFalse(parsed["blackhole_verified"])

            fail_verify = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "inspect_fraud_db.py"), str(src), "--verify-blackhole"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(fail_verify.returncode, 1)


class TestDomainRulesGenerator(unittest.TestCase):
    def test_domain_to_dns_hex(self) -> None:
        self.assertEqual(
            generate_rules.domain_to_dns_hex("m.zzhc.vnet.cn"),
            "|01|m|04|zzhc|04|vnet|02|cn|",
        )
        self.assertEqual(
            generate_rules.domain_to_dns_hex("flash.sec.miui.com"),
            "|05|flash|03|sec|04|miui|03|com|",
        )
        self.assertEqual(
            generate_rules.domain_to_dns_hex("virus-engine.sec.miui.com"),
            "|0c|virus-engine|03|sec|04|miui|03|com|",
        )

    def test_catalog_disjointness_and_conflict_rejection(self) -> None:
        catalog = generate_rules.load_domain_catalog()
        allow_set = {entry["domain"] for entry in catalog["allow_critical"]}
        blocked = [entry["domain"] for entry in generate_rules.iter_blocked_entries(catalog, True)]
        self.assertEqual(len(blocked), len(set(blocked)))
        self.assertTrue(allow_set.isdisjoint(set(blocked)))

        # Exact collision must fail validation
        bad = copy.deepcopy(catalog)
        bad["block_core"][0]["domain"] = "fraud-detection.engine.miui.com"
        with self.assertRaises(ValueError):
            generate_rules.validate_catalog(bad)

        # Parent domain covering an allow_critical domain must fail validation
        bad_parent = copy.deepcopy(catalog)
        bad_parent["block_xiaomi_extended"][0]["domain"] = "engine.miui.com"
        with self.assertRaises(ValueError):
            generate_rules.validate_catalog(bad_parent)

    def test_generated_rulesets_up_to_date_and_valid(self) -> None:
        catalog = generate_rules.load_domain_catalog()
        mismatches = generate_rules.check_outputs(catalog, GENERATED_DIR)
        self.assertEqual(mismatches, [], f"Generated rulesets drifted: {mismatches}")

        sb_data = json.loads((GENERATED_DIR / "singbox_ruleset.json").read_text(encoding="utf-8"))
        self.assertEqual(sb_data["version"], 2)
        expected_domains = [e["domain"] for e in generate_rules.iter_blocked_entries(catalog, True)]
        self.assertEqual(sb_data["rules"][0]["domain_suffix"], expected_domains)

        ag_text = (GENERATED_DIR / "adguard_filter.txt").read_text(encoding="utf-8")
        for allow in catalog["allow_critical"]:
            self.assertIn(f"@@||{allow['domain']}^", ag_text)
        for dom in expected_domains:
            self.assertIn(f"||{dom}^", ag_text)

        clash_text = (GENERATED_DIR / "clash_mihomo.yaml").read_text(encoding="utf-8")
        payload_section = clash_text.split("payload:\n", 1)[1]
        for allow in catalog["allow_critical"]:
            self.assertNotIn(allow["domain"], payload_section)
        for dom in expected_domains:
            self.assertIn(f"- DOMAIN-SUFFIX,{dom}", payload_section)

    def test_apply_root_remediation_domain_hex_sync(self) -> None:
        catalog = generate_rules.load_domain_catalog()
        script_text = (SCRIPTS_DIR / "apply_root_remediation.sh").read_text(encoding="utf-8")
        matches = re.findall(
            r'^\s*add_domain_block\s+"([^"]+)"\s+"([^"]+)"\s*$',
            script_text,
            flags=re.MULTILINE,
        )
        expected = [
            (entry["domain"], generate_rules.domain_to_dns_hex(entry["domain"]))
            for entry in generate_rules.iter_blocked_entries(catalog, include_extended=True)
        ]
        self.assertEqual(matches, expected)


class TestShellScriptsSafetyAndSyntax(unittest.TestCase):
    def test_lf_line_endings_everywhere(self) -> None:
        targets = (
            list(SCRIPTS_DIR.glob("*.sh"))
            + list(SCRIPTS_DIR.glob("*.py"))
            + [RULES_DIR / "domains.json"]
            + list(GENERATED_DIR.glob("*"))
            + list((REPO_ROOT / "tests").glob("*.py"))
        )
        for path in targets:
            self.assertNotIn(b"\r", path.read_bytes(), f"CRLF byte found in {path}")

    def test_posix_sh_syntax_check(self) -> None:
        sh_bin = find_posix_sh()
        self.assertIsNotNone(sh_bin, "POSIX sh binary is required to validate shell syntax")
        assert sh_bin is not None

        for sh_file in sorted(SCRIPTS_DIR.glob("*.sh")):
            proc = subprocess.run([sh_bin, "-n", str(sh_file)], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, f"sh -n failed on {sh_file.name}: {proc.stderr}")

        # Also validate the embedded 99_privacy_guard.sh heredoc inside apply_root_remediation.sh
        root_text = (SCRIPTS_DIR / "apply_root_remediation.sh").read_text(encoding="utf-8")
        m = re.search(r"cat << 'EOF'\n(.*?)\nEOF\n", root_text, flags=re.DOTALL)
        self.assertIsNotNone(m, "Could not locate embedded 99_privacy_guard.sh heredoc")
        assert m is not None
        with tempfile.TemporaryDirectory() as tmpdir:
            boot_tmp = Path(tmpdir) / "99_privacy_guard.sh"
            boot_tmp.write_text("#!/system/bin/sh\n" + m.group(1) + "\n", encoding="utf-8", newline="\n")
            proc = subprocess.run([sh_bin, "-n", str(boot_tmp)], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, f"sh -n failed on embedded boot script: {proc.stderr}")

    def test_core_safety_invariants(self) -> None:
        protected_pkgs = (
            "com.miui.securitycenter",
            "com.miui.securitycore",
            "com.xiaomi.xmsf",
            "com.xiaomi.finddevice",
            "com.android.htmlviewer",
            "com.qualcomm.qti.poweroffalarm",
        )
        catalog = generate_rules.load_domain_catalog()
        allow_domains = [e["domain"] for e in catalog["allow_critical"]]

        for sh_file in sorted(SCRIPTS_DIR.glob("*.sh")):
            text = sh_file.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"(iptables|ip6tables|\$IPT)\s+-F\s+OUTPUT", sh_file.name)
            self.assertNotIn("mount --bind", text, sh_file.name)

            for pkg in protected_pkgs:
                # Must never disable/uninstall the protected whole package (sub-component disables have '/')
                self.assertNotRegex(
                    text,
                    rf"\bpm\s+(disable|disable-user|uninstall)\b[^\n]*\b{re.escape(pkg)}(?!/)",
                    f"{sh_file.name} must not disable/uninstall protected package {pkg}",
                )

            if sh_file.name != "rollback_privacy_guard.sh":
                for allow_dom in allow_domains:
                    self.assertNotRegex(
                        text,
                        rf'add_domain_block\s+"{re.escape(allow_dom)}"',
                        f"{sh_file.name} must never block allow_critical domain {allow_dom}",
                    )

        # Ensure UID > 10000 protection is present in root and ADB firewall code
        root_text = (SCRIPTS_DIR / "apply_root_remediation.sh").read_text(encoding="utf-8")
        adb_text = (SCRIPTS_DIR / "apply_adb_remediation.sh").read_text(encoding="utf-8")
        self.assertIn('"$uid" -gt 10000', root_text)
        self.assertIn('"$uid" -gt 10000', adb_text)

    def test_rollback_symmetry(self) -> None:
        root_text = (SCRIPTS_DIR / "apply_root_remediation.sh").read_text(encoding="utf-8")
        rollback_text = (SCRIPTS_DIR / "rollback_privacy_guard.sh").read_text(encoding="utf-8")

        sec_block_match = re.search(r'SEC_COMPONENTS="\n(.*?)\n"', root_text, flags=re.DOTALL)
        self.assertIsNotNone(sec_block_match)
        assert sec_block_match is not None
        disabled_comps = [line.strip() for line in sec_block_match.group(1).splitlines() if line.strip()]
        self.assertEqual(len(disabled_comps), 11)
        for comp in disabled_comps:
            self.assertIn(comp, rollback_text, f"Rollback missing SecurityCenter component {comp}")

        self.assertIn("com.android.htmlviewer READ_PHONE_STATE allow", rollback_text)
        self.assertIn("com.android.htmlviewer READ_DEVICE_IDENTIFIERS default", rollback_text)
        self.assertIn("set-package-networking-enabled true", rollback_text)

    def test_android16_live_regressions(self) -> None:
        root_text = (SCRIPTS_DIR / "apply_root_remediation.sh").read_text(encoding="utf-8")
        adb_text = (SCRIPTS_DIR / "apply_adb_remediation.sh").read_text(encoding="utf-8")
        audit_text = (SCRIPTS_DIR / "audit_privacy_leaks.sh").read_text(encoding="utf-8")
        verify_text = (SCRIPTS_DIR / "verify_post_reboot.sh").read_text(encoding="utf-8")

        self.assertNotIn("lock_unit_mapping", root_text)
        self.assertNotIn("lock_unit_mapping", audit_text)

        self.assertIn("awk", audit_text)
        self.assertNotIn("grep -B 35", audit_text)
        self.assertIn("cmd connectivity get-chain3-enabled", audit_text)

        self.assertIn("vendor\\.xiaomi\\.hardware\\.misight", audit_text)
        self.assertIn("vendor\\.xiaomi\\.hardware\\.misight", verify_text)
        self.assertIn("vendor\\.xiaomi\\.hardware\\.misight", root_text)
        self.assertIn("vendor\\.xiaomi\\.hardware\\.misight", adb_text)
        self.assertIn("[s]ecuritycenter", verify_text)
        self.assertIn("cmd connectivity get-chain3-enabled", verify_text)
        self.assertIn("$IPT -w 5", root_text)
        self.assertIn("$IPT -w 5", (SCRIPTS_DIR / "rollback_privacy_guard.sh").read_text(encoding="utf-8"))
        self.assertIn('if [ -n "$_out" ]', verify_text)
        self.assertNotIn("2>/dev/null || echo 'CLEAN:", verify_text)


if __name__ == "__main__":
    unittest.main()
