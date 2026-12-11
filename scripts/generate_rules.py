#!/usr/bin/env python3
"""
Single-source domain catalog validator and multi-format ruleset generator.

Reads rules/domains.json and produces:
  - rules/generated/clash_mihomo.yaml   (Clash / Mihomo / FlClash classical rule-provider)
  - rules/generated/singbox_ruleset.json (Sing-box headless rule-set v2)
  - rules/generated/adguard_filter.txt   (AdGuard / AdGuardHome / NextDNS filter with allowlists)
  - --iptables-snippet                   (POSIX sh add_domain_block calls with DNS wire-format hex)
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CATALOG_PATH = REPO_ROOT / "rules" / "domains.json"
DEFAULT_OUT_DIR = REPO_ROOT / "rules" / "generated"

DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
BLOCK_TIERS = ("block_core", "block_carrier_dm", "block_xiaomi_extended")


def validate_domain(domain: str) -> None:
    """Validate that a domain is a normalized lowercase FQDN."""
    if not isinstance(domain, str) or not domain or len(domain) > 253:
        raise ValueError(f"Invalid domain string: {domain!r}")
    if domain != domain.lower() or domain.startswith(".") or domain.endswith("."):
        raise ValueError(f"Domain must be normalized lowercase without leading/trailing dots: {domain!r}")
    labels = domain.split(".")
    if len(labels) < 2:
        raise ValueError(f"Domain must contain at least two labels: {domain!r}")
    for label in labels:
        if not DOMAIN_LABEL_RE.match(label):
            raise ValueError(f"Invalid DNS label {label!r} in domain {domain!r}")


def _domain_matches_or_overlaps(a: str, b: str) -> bool:
    """Return True if domain a equals b, is a subdomain of b, or is a parent suffix of b."""
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def load_domain_catalog(path: Path | str | None = None) -> dict[str, Any]:
    """Load and validate the canonical JSON domain catalog."""
    catalog_path = Path(path) if path is not None else DEFAULT_CATALOG_PATH
    with catalog_path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    validate_catalog(data)
    return data


def validate_catalog(data: dict[str, Any]) -> None:
    """Validate schema, uniqueness, and strict disjointness from allow_critical."""
    if data.get("schema_version") != 1:
        raise ValueError(f"Unsupported schema_version: {data.get('schema_version')!r}")

    seen_domains: dict[str, str] = {}
    allow_domains: list[str] = []

    allow_entries = data.get("allow_critical")
    if not isinstance(allow_entries, list) or not allow_entries:
        raise ValueError("allow_critical must be a non-empty list")

    for entry in allow_entries:
        dom = entry.get("domain")
        reason = entry.get("reason")
        validate_domain(dom)
        if not reason or not isinstance(reason, str):
            raise ValueError(f"allow_critical entry {dom!r} is missing a reason")
        if dom in seen_domains:
            raise ValueError(f"Duplicate domain {dom!r} across catalog sections")
        seen_domains[dom] = "allow_critical"
        allow_domains.append(dom)

    for tier in BLOCK_TIERS:
        entries = data.get(tier)
        if not isinstance(entries, list) or not entries:
            raise ValueError(f"{tier} must be a non-empty list")
        for entry in entries:
            dom = entry.get("domain")
            cat = entry.get("category")
            desc = entry.get("description")
            validate_domain(dom)
            if not cat or not desc:
                raise ValueError(f"{tier} entry {dom!r} must include category and description")
            if dom in seen_domains:
                raise ValueError(f"Duplicate domain {dom!r} in {tier} (already in {seen_domains[dom]})")
            for allowed in allow_domains:
                if _domain_matches_or_overlaps(dom, allowed):
                    raise ValueError(
                        f"Blocked domain {dom!r} in {tier} conflicts with allow_critical {allowed!r}"
                    )
            seen_domains[dom] = tier


def iter_blocked_entries(data: dict[str, Any], include_extended: bool = True) -> list[dict[str, str]]:
    """Return blocked entries in deterministic tier order."""
    tiers = BLOCK_TIERS if include_extended else ("block_core",)
    result: list[dict[str, str]] = []
    for tier in tiers:
        result.extend(data[tier])
    return result


def domain_to_dns_hex(domain: str) -> str:
    """Convert a domain name into iptables xt_string DNS wire-format hex pattern."""
    validate_domain(domain)
    parts: list[str] = []
    for label in domain.split("."):
        raw = label.encode("ascii")
        parts.append(f"|{len(raw):02x}|{label}")
    return "".join(parts) + "|"


def render_clash_yaml(data: dict[str, Any]) -> str:
    """Render Clash / Mihomo / FlClash classical rule-provider YAML."""
    lines = [
        "# Android Privacy Guard - Clash / Mihomo / FlClash Classical Rule Provider",
        "# Generated from rules/domains.json via scripts/generate_rules.py",
        "# Usage as rule-provider: set `behavior: classical` and point rule to REJECT.",
        "# Or append `,REJECT` to lines below for direct Mihomo `rules:` entries.",
        "#",
        "# Intentionally NOT blocked (critical functionality & safety):",
    ]
    for allow in data["allow_critical"]:
        lines.append(f"#   - {allow['domain']} ({allow['reason']})")
    lines.append("payload:")

    tier_labels = (
        ("block_core", "Core HyperOS / MIUI telemetry, cloud scan, and Unicom DM"),
        ("block_carrier_dm", "China Telecom & China Mobile carrier DM registration"),
        ("block_xiaomi_extended", "Xiaomi Global ROM & extended ad/scanner endpoints"),
    )
    for tier, label in tier_labels:
        lines.append(f"  # {label}")
        for entry in data[tier]:
            lines.append(f"  - DOMAIN-SUFFIX,{entry['domain']}")
    return "\n".join(lines) + "\n"


def render_singbox_json(data: dict[str, Any]) -> str:
    """Render Sing-box v2 headless rule-set JSON."""
    domains = [entry["domain"] for entry in iter_blocked_entries(data, include_extended=True)]
    payload = {
        "version": 2,
        "rules": [
            {
                "domain_suffix": domains,
            }
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


def render_adguard_filter(data: dict[str, Any]) -> str:
    """Render AdGuard / AdGuardHome / NextDNS filter with explicit critical allowlists."""
    lines = [
        "! Title: Android Privacy Guard Telemetry & Carrier DM Filter",
        "! Description: Blocks verified HyperOS/MIUI/OEM telemetry and carrier DM probes while safeguarding NFC & 110/120 endpoints.",
        "! Generated from rules/domains.json via scripts/generate_rules.py",
        "!",
        "! === Critical Allowlist Exceptions (Never Block) ===",
    ]
    for allow in data["allow_critical"]:
        lines.append(f"! {allow['reason']}")
        lines.append(f"@@||{allow['domain']}^")

    tier_labels = (
        ("block_core", "Core HyperOS / MIUI Telemetry & Unicom DM"),
        ("block_carrier_dm", "Carrier DM Auto-Registration (Telecom / Mobile)"),
        ("block_xiaomi_extended", "Xiaomi Extended & Global ROM Endpoints"),
    )
    for tier, label in tier_labels:
        lines.append("!")
        lines.append(f"! === {label} ===")
        for entry in data[tier]:
            lines.append(f"! [{entry['category']}] {entry['description']}")
            lines.append(f"||{entry['domain']}^")
    return "\n".join(lines) + "\n"


def render_iptables_snippet(data: dict[str, Any]) -> str:
    """Render POSIX shell add_domain_block lines matching apply_root_remediation.sh."""
    lines = ["# Core domains (block_core)"]
    for entry in data["block_core"]:
        dom = entry["domain"]
        hx = domain_to_dns_hex(dom)
        lines.append(f'add_domain_block "{dom}" "{hx}"')

    lines.append("")
    lines.append("# Extended carrier DM & Global ROM domains (block_carrier_dm + block_xiaomi_extended)")
    for tier in ("block_carrier_dm", "block_xiaomi_extended"):
        for entry in data[tier]:
            dom = entry["domain"]
            hx = domain_to_dns_hex(dom)
            lines.append(f'add_domain_block "{dom}" "{hx}"')
    return "\n".join(lines) + "\n"


def build_outputs(data: dict[str, Any]) -> dict[str, str]:
    """Return mapping of output filename to rendered UTF-8 LF text."""
    return {
        "clash_mihomo.yaml": render_clash_yaml(data),
        "singbox_ruleset.json": render_singbox_json(data),
        "adguard_filter.txt": render_adguard_filter(data),
    }


def write_outputs(data: dict[str, Any], out_dir: Path) -> list[Path]:
    """Write all generated ruleset files using LF line endings."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for filename, content in build_outputs(data).items():
        target = out_dir / filename
        with target.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        written.append(target)
    return written


def check_outputs(data: dict[str, Any], out_dir: Path) -> list[str]:
    """Verify generated files on disk match freshly rendered outputs byte-for-byte."""
    mismatches: list[str] = []
    for filename, expected in build_outputs(data).items():
        target = out_dir / filename
        if not target.exists():
            mismatches.append(f"Missing generated file: {target}")
            continue
        with target.open("r", encoding="utf-8", newline="") as fh:
            actual = fh.read()
        if "\r" in actual:
            mismatches.append(f"CRLF detected in {target}")
            continue
        if actual != expected:
            mismatches.append(f"Out-of-date generated file: {target}")
    return mismatches


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--catalog",
        type=Path,
        default=DEFAULT_CATALOG_PATH,
        help="Path to domains.json catalog (default: rules/domains.json)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_OUT_DIR,
        help="Output directory for generated rulesets (default: rules/generated)",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--write",
        action="store_true",
        help="Write generated ruleset files to --out-dir (default)",
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help="Check that generated rulesets on disk match domains.json exactly",
    )
    mode.add_argument(
        "--iptables-snippet",
        action="store_true",
        help="Print POSIX sh add_domain_block lines with DNS wire-format hex strings",
    )
    args = parser.parse_args(argv)

    data = load_domain_catalog(args.catalog)

    if args.iptables_snippet:
        sys.stdout.write(render_iptables_snippet(data))
        return 0

    if args.check:
        mismatches = check_outputs(data, args.out_dir)
        if mismatches:
            for item in mismatches:
                print(f"[FAIL] {item}", file=sys.stderr)
            return 1
        print(f"[OK] All generated rulesets in {args.out_dir} match {args.catalog}.")
        return 0

    written = write_outputs(data, args.out_dir)
    for path in written:
        print(f"[OK] Wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
