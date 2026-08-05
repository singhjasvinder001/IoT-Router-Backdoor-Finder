import argparse
import math
import re
import sys


HARDCODED_PASSWORD_PATTERNS = [
    rb"(?i)(passwd|password|pass|pwd)\s*=\s*['\"]([^'\"]{4,})['\"]",
    rb"(?i)(admin_pass|root_pass|user_pass)\s*['\"]?=\s*['\"]([^'\"]{4,})['\"]",
    rb"(?i)telnet.*(?:en|dis)able.*=.*['\"]([^'\"]+)['\"]",
    rb"(?i)http_passwd\s*=\s*['\"]([^'\"]+)['\"]",
]

TELNET_ENABLE_STRINGS = [
    rb"(?i)telnetd\s*-l\s*/bin/sh",
    rb"(?i)telnet\s+enable\s*=\s*1",
    rb"(?i)utelnetd",
    rb"(?i)telnetd.*-p\s*\d+",
    rb"busybox\s+telnetd",
]

NVRAM_BACKDOOR_KEYS = [
    rb"(?i)nvram\s+set\s+\w+_backdoor",
    rb"(?i)nvram\s+get\s+\w+_debug",
    rb"(?i)nvram_set\s*\(\s*['\"]telnetd",
    rb"(?i)nvram\s+commit",
    rb"backdoor.*=.*['\"]([^'\"]+)['\"]",
    rb"(?i)wl0_ssid.*=.*backdoor",
    rb"(?i)debug\s*=\s*['\"]?1['\"]?",
]

DEBUG_SHELL_PATTERNS = [
    rb"(?i)/bin/sh\s*-i",
    rb"(?i)system\s*\(\s*['\"]telnetd",
    rb"(?i)exec\s*\(\s*['\"]/bin/sh",
    rb"(?i)dropbear.*-R",
    rb"(?i)shell\s*=.*['\"]/bin/sh['\"]",
    rb"(?i)debug.*shell.*enable",
    rb"(?i)setsid\s+\/bin\/sh",
    rb"(?i)bash\s+-i\s*>&?\s*/dev/tcp",
]


def compute_entropy(data):
    if not data:
        return 0.0
    freq = [0] * 256
    for byte in data:
        freq[byte] += 1
    entropy = 0.0
    for count in freq:
        if count > 0:
            p = count / len(data)
            entropy -= p * math.log2(p)
    return entropy


def extract_strings(data, min_len=4):
    strings = []
    current = []
    for byte in data:
        if 0x20 <= byte <= 0x7E:
            current.append(chr(byte))
        else:
            if len(current) >= min_len:
                strings.append("".join(current))
            current = []
    if len(current) >= min_len:
        strings.append("".join(current))
    return strings


def scan_patterns(data, patterns, label):
    results = []
    for pattern in patterns:
        for match in re.finditer(pattern, data):
            context_start = max(0, match.start() - 16)
            context_end = min(len(data), match.end() + 16)
            context = data[context_start:context_end]
            results.append({
                "type": label,
                "offset": match.start(),
                "matched": match.group()[:80],
                "context": context[:96],
            })
    return results


def scan_region(data, offset, size, region_name):
    region = data[offset:offset + size]
    findings = []
    findings.extend(scan_patterns(region, HARDCODED_PASSWORD_PATTERNS, "password"))
    findings.extend(scan_patterns(region, TELNET_ENABLE_STRINGS, "telnet"))
    findings.extend(scan_patterns(region, NVRAM_BACKDOOR_KEYS, "nvram_backdoor"))
    findings.extend(scan_patterns(region, DEBUG_SHELL_PATTERNS, "debug_shell"))

    entropy = compute_entropy(region)
    if entropy > 7.0:
        findings.append({
            "type": "high_entropy",
            "offset": offset,
            "matched": f"Entropy {entropy:.2f}",
            "context": region[:64].hex()[:80],
        })
    return findings


def main():
    parser = argparse.ArgumentParser(description="IoT router firmware backdoor finder")
    parser.add_argument("firmware", help="Firmware binary file")
    parser.add_argument("--strings", action="store_true", help="Extract all strings")
    parser.add_argument("--min-string-len", type=int, default=6, help="Minimum string length")
    args = parser.parse_args()

    with open(args.firmware, "rb") as f:
        data = f.read()

    print(f"[*] Scanning {args.firmware} ({len(data)} bytes, {compute_entropy(data):.2f} entropy)")

    all_findings = []

    all_findings.extend(scan_patterns(data, HARDCODED_PASSWORD_PATTERNS, "password"))
    all_findings.extend(scan_patterns(data, TELNET_ENABLE_STRINGS, "telnet"))
    all_findings.extend(scan_patterns(data, NVRAM_BACKDOOR_KEYS, "nvram_backdoor"))
    all_findings.extend(scan_patterns(data, DEBUG_SHELL_PATTERNS, "debug_shell"))

    entropy = compute_entropy(data)
    if entropy > 7.5:
        all_findings.append({
            "type": "high_entropy",
            "offset": 0,
            "matched": f"Global entropy {entropy:.2f} (possibly encrypted)",
            "context": "",
        })

    if args.strings:
        strings = extract_strings(data, args.min_string_len)
        print(f"\n[*] Extracted {len(strings)} strings (min {args.min_string_len} chars):")
        for s in strings[:200]:
            print(f"  {s[:120]}")

    if all_findings:
        print(f"\n[*] Found {len(all_findings)} suspicious items:")
        findings_by_type = {}
        for f in all_findings:
            findings_by_type.setdefault(f["type"], []).append(f)

        for ftype, items in sorted(findings_by_type.items()):
            print(f"\n  [{ftype.upper()}] ({len(items)} matches)")
            for item in items[:20]:
                offset_str = f"@0x{item['offset']:08X}" if isinstance(item["offset"], int) else ""
                print(f"    {offset_str} {item['matched'][:100]}")
                if item["context"] and len(item["context"]) > 4:
                    ctx = item["context"]
                    if isinstance(ctx, bytes):
                        ctx = ctx.decode("ascii", errors="replace")[:80]
                    print(f"            ctx: {ctx}")
    else:
        print("\n  No suspicious patterns found.")


if __name__ == "__main__":
    main()
