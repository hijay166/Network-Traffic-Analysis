#!/usr/bin/env python3
"""
zeek_log_parser.py — Zeek Log Parser and Analyser
Author: Tobi Bolaji (@hijay166)

Parses Zeek (Bro) log files generated after running:
    zeek -r suspicious.pcap

Analyses:
  - conn.log   → network connections, long-duration, high-volume
  - dns.log    → DNS queries, tunnelling detection
  - http.log   → HTTP requests, suspicious user-agents, downloads
  - files.log  → files transferred, hashes

Usage:
    zeek -r suspicious.pcap                  # Generate Zeek logs first
    python3 zeek_log_parser.py --log-dir .
    python3 zeek_log_parser.py --log-dir ./zeek-output --output summary.txt
"""

import argparse
import csv
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime


# ── Zeek Log Reader ──────────────────────────────────────────────────────────

def read_zeek_log(filepath: str) -> list:
    """
    Read a Zeek TSV log file, skipping comment/header lines.
    Returns a list of dicts, one per log entry.
    """
    if not os.path.exists(filepath):
        return []

    rows = []
    headers = []

    with open(filepath, "r", errors="ignore") as f:
        for line in f:
            line = line.rstrip("\n")

            if line.startswith("#fields"):
                headers = line.split("\t")[1:]
            elif line.startswith("#"):
                continue
            elif headers:
                values = line.split("\t")
                if len(values) == len(headers):
                    rows.append(dict(zip(headers, values)))

    return rows


# ── Analysis Functions ────────────────────────────────────────────────────────

def analyse_conn_log(rows: list) -> dict:
    """Analyse conn.log for suspicious connections."""

    results = {
        "total_connections": len(rows),
        "external_connections": [],
        "long_duration": [],
        "high_bytes": [],
        "suspicious_ports": [],
        "top_talkers": Counter(),
    }

    PRIVATE_PREFIXES = ("10.", "192.168.", "172.16.", "172.17.", "172.18.",
                        "172.19.", "172.20.", "172.21.", "172.22.", "172.23.",
                        "172.24.", "172.25.", "172.26.", "172.27.", "172.28.",
                        "172.29.", "172.30.", "172.31.", "127.", "169.254.")

    SUSPICIOUS_PORTS = {"4444", "1337", "9001", "9050", "31337", "6667", "8080"}

    def is_external(ip):
        return not any(ip.startswith(p) for p in PRIVATE_PREFIXES)

    for row in rows:
        src = row.get("id.orig_h", "-")
        dst = row.get("id.resp_h", "-")
        dport = row.get("id.resp_p", "-")
        proto = row.get("proto", "-")
        duration = row.get("duration", "-")
        orig_bytes = row.get("orig_bytes", "0")
        resp_bytes = row.get("resp_bytes", "0")
        service = row.get("service", "-")

        # Track top talkers
        if is_external(dst):
            results["top_talkers"][dst] += 1

        # Long duration connections (> 300s)
        try:
            dur = float(duration)
            if dur > 300 and is_external(dst):
                results["long_duration"].append({
                    "src": src, "dst": dst, "port": dport,
                    "duration_s": round(dur, 1), "service": service,
                })
        except (ValueError, TypeError):
            pass

        # High byte transfers (> 5MB)
        try:
            total_bytes = int(orig_bytes or 0) + int(resp_bytes or 0)
            if total_bytes > 5_000_000 and is_external(dst):
                results["high_bytes"].append({
                    "src": src, "dst": dst, "port": dport,
                    "total_mb": round(total_bytes / 1_048_576, 1),
                })
        except (ValueError, TypeError):
            pass

        # Suspicious ports
        if dport in SUSPICIOUS_PORTS and is_external(dst):
            results["suspicious_ports"].append({
                "src": src, "dst": dst, "port": dport, "proto": proto,
            })

    return results


def analyse_dns_log(rows: list) -> dict:
    """Analyse dns.log for tunnelling and suspicious queries."""

    results = {
        "total_queries": len(rows),
        "unique_domains": Counter(),
        "long_queries": [],
        "txt_queries": [],
        "nxdomain_count": 0,
        "top_queried": Counter(),
    }

    for row in rows:
        qtype = row.get("qtype_name", "-")
        query = row.get("query", "-")
        rcode = row.get("rcode_name", "-")
        src = row.get("id.orig_h", "-")

        if not query or query == "-":
            continue

        results["top_queried"][query] += 1

        # Extract base domain
        parts = query.split(".")
        if len(parts) >= 2:
            base = ".".join(parts[-2:])
            results["unique_domains"][base] += 1

        # Long subdomain = tunnelling candidate
        label = parts[0] if parts else ""
        if len(label) > 50:
            results["long_queries"].append({
                "src": src,
                "query": query,
                "label_len": len(label),
                "entropy": _entropy(label),
            })

        # DNS TXT queries (used in tunnelling)
        if qtype == "TXT":
            results["txt_queries"].append({"src": src, "query": query})

        # NXDOMAIN responses (DGA activity)
        if rcode == "NXDOMAIN":
            results["nxdomain_count"] += 1

    return results


def analyse_http_log(rows: list) -> dict:
    """Analyse http.log for suspicious HTTP activity."""

    results = {
        "total_requests": len(rows),
        "hosts": Counter(),
        "user_agents": Counter(),
        "suspicious_downloads": [],
        "post_requests": [],
        "suspicious_uas": [],
    }

    SUSPICIOUS_UA_KEYWORDS = [
        "python", "curl", "wget", "go-http", "libwww", "masscan",
        "Mozilla/4.0 (compatible; MSIE 6", "Mozilla/4.0 (compatible; MSIE 7",
    ]
    EXEC_EXTENSIONS = [".exe", ".dll", ".ps1", ".bat", ".vbs", ".hta", ".msi"]

    for row in rows:
        host = row.get("host", "-")
        uri = row.get("uri", "-")
        method = row.get("method", "-")
        ua = row.get("user_agent", "-")
        src = row.get("id.orig_h", "-")
        dst = row.get("id.resp_h", "-")

        if host and host != "-":
            results["hosts"][host] += 1

        if ua and ua != "-":
            results["user_agents"][ua] += 1
            if any(k.lower() in ua.lower() for k in SUSPICIOUS_UA_KEYWORDS):
                if ua not in results["suspicious_uas"]:
                    results["suspicious_uas"].append(ua)

        # Suspicious file downloads
        if uri and any(uri.lower().endswith(ext) for ext in EXEC_EXTENSIONS):
            results["suspicious_downloads"].append({
                "src": src, "dst": dst,
                "url": f"http://{host}{uri}",
                "ua": ua,
            })

        # POST requests (possible data exfiltration or C2)
        if method == "POST":
            results["post_requests"].append({
                "src": src, "dst": dst, "host": host, "uri": uri,
            })

    return results


def analyse_files_log(rows: list) -> dict:
    """Analyse files.log for transferred files and hashes."""

    results = {"total_files": len(rows), "executables": [], "with_hashes": []}

    EXEC_MIME = ["application/x-dosexec", "application/octet-stream",
                 "application/x-executable", "application/x-msi"]

    for row in rows:
        mime = row.get("mime_type", "-")
        sha256 = row.get("sha256", "-")
        md5 = row.get("md5", "-")
        filename = row.get("filename", "-")
        source = row.get("id.orig_h", "-")

        if mime in EXEC_MIME:
            results["executables"].append({
                "filename": filename, "mime": mime,
                "sha256": sha256, "md5": md5, "src": source,
            })

        if sha256 != "-" and sha256:
            results["with_hashes"].append({
                "filename": filename, "sha256": sha256, "mime": mime,
            })

    return results


# ── Helpers ──────────────────────────────────────────────────────────────────

def _entropy(s: str) -> float:
    import math
    from collections import Counter
    if not s:
        return 0.0
    freq = Counter(s)
    length = len(s)
    return round(-sum((c / length) * math.log2(c / length) for c in freq.values()), 2)


# ── Report ────────────────────────────────────────────────────────────────────

def print_report(log_dir: str, conn: dict, dns: dict, http: dict, files: dict,
                 output_file: str = None):

    lines = []

    def add(line=""):
        lines.append(line)

    add("=" * 65)
    add("  ZEEK LOG ANALYSIS REPORT")
    add(f"  Log Directory : {log_dir}")
    add(f"  Generated     : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    add(f"  Analyst       : Tobi Bolaji (@hijay166)")
    add("=" * 65)

    # ── Connection Summary ────────────────────────────────────────────────
    add("\n[CONNECTIONS] conn.log")
    add(f"  Total connections : {conn['total_connections']:,}")

    if conn["suspicious_ports"]:
        add(f"\n  [!] SUSPICIOUS PORTS ({len(conn['suspicious_ports'])} hits)")
        for hit in conn["suspicious_ports"][:10]:
            add(f"    ⚠️  {hit['src']} → {hit['dst']}:{hit['port']} ({hit['proto']})")

    if conn["long_duration"]:
        add(f"\n  [!] LONG-DURATION CONNECTIONS ({len(conn['long_duration'])} hits)")
        for c in sorted(conn["long_duration"], key=lambda x: x["duration_s"], reverse=True)[:5]:
            add(f"    • {c['src']} → {c['dst']}:{c['port']} | {c['duration_s']}s | {c['service']}")

    if conn["high_bytes"]:
        add(f"\n  [!] HIGH VOLUME TRANSFERS ({len(conn['high_bytes'])} hits)")
        for c in sorted(conn["high_bytes"], key=lambda x: x["total_mb"], reverse=True)[:5]:
            add(f"    • {c['src']} → {c['dst']}:{c['port']} | {c['total_mb']} MB")

    add("\n  Top External IPs:")
    for ip, count in conn["top_talkers"].most_common(10):
        add(f"    {count:>6}x  {ip}")

    # ── DNS Summary ───────────────────────────────────────────────────────
    add(f"\n[DNS] dns.log")
    add(f"  Total queries    : {dns['total_queries']:,}")
    add(f"  Unique domains   : {len(dns['unique_domains']):,}")
    add(f"  NXDOMAIN count   : {dns['nxdomain_count']:,}" + (
        "  ⚠️  HIGH — possible DGA" if dns["nxdomain_count"] > 50 else ""))

    if dns["long_queries"]:
        add(f"\n  [!] LONG DNS QUERIES — possible tunnelling ({len(dns['long_queries'])})")
        for q in dns["long_queries"][:5]:
            add(f"    ⚠️  Len:{q['label_len']}  Entropy:{q['entropy']}  Src:{q['src']}")
            add(f"       {q['query'][:80]}")

    if dns["txt_queries"]:
        add(f"\n  [!] DNS TXT QUERIES ({len(dns['txt_queries'])}) — C2/exfil indicator")
        for t in dns["txt_queries"][:5]:
            add(f"    • {t['src']} queried {t['query']}")

    add("\n  Top Queried Domains:")
    for domain, count in dns["top_queried"].most_common(10):
        add(f"    {count:>6}x  {domain}")

    # ── HTTP Summary ──────────────────────────────────────────────────────
    add(f"\n[HTTP] http.log")
    add(f"  Total requests : {http['total_requests']:,}")
    add(f"  POST requests  : {len(http['post_requests']):,}")

    if http["suspicious_downloads"]:
        add(f"\n  [!] SUSPICIOUS FILE DOWNLOADS ({len(http['suspicious_downloads'])})")
        for dl in http["suspicious_downloads"]:
            add(f"    🔴 {dl['url']}")
            add(f"       From: {dl['src']}  UA: {dl['ua'][:60]}")

    if http["suspicious_uas"]:
        add(f"\n  [!] SUSPICIOUS USER-AGENTS")
        for ua in http["suspicious_uas"]:
            add(f"    ⚠️  {ua}")

    add("\n  Top HTTP Hosts:")
    for host, count in http["hosts"].most_common(10):
        add(f"    {count:>6}x  {host}")

    # ── Files Summary ─────────────────────────────────────────────────────
    if files["total_files"] > 0:
        add(f"\n[FILES] files.log")
        add(f"  Total files : {files['total_files']:,}")

        if files["executables"]:
            add(f"\n  [!] EXECUTABLE FILES TRANSFERRED ({len(files['executables'])})")
            for exe in files["executables"]:
                add(f"    🔴 {exe['filename']} ({exe['mime']})")
                add(f"       SHA256: {exe['sha256']}")

    add("\n" + "=" * 65)
    add("  END OF REPORT")
    add("=" * 65)

    output = "\n".join(lines)
    print(output)

    if output_file:
        with open(output_file, "w") as f:
            f.write(output)
        print(f"\n[+] Saved to: {output_file}")


# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Zeek Log Parser — Tobi Bolaji (@hijay166)",
        epilog="""
First generate Zeek logs:
    zeek -r suspicious.pcap

Then parse them:
    python3 zeek_log_parser.py --log-dir .
    python3 zeek_log_parser.py --log-dir ./zeek-out --output report.txt
        """
    )
    parser.add_argument("--log-dir", required=True, help="Directory containing Zeek logs")
    parser.add_argument("--output", help="Save report to file")

    args = parser.parse_args()

    if not os.path.isdir(args.log_dir):
        print(f"[!] Directory not found: {args.log_dir}")
        sys.exit(1)

    print(f"[*] Reading Zeek logs from: {args.log_dir}")

    conn_rows = read_zeek_log(os.path.join(args.log_dir, "conn.log"))
    dns_rows  = read_zeek_log(os.path.join(args.log_dir, "dns.log"))
    http_rows = read_zeek_log(os.path.join(args.log_dir, "http.log"))
    file_rows = read_zeek_log(os.path.join(args.log_dir, "files.log"))

    print(f"[+] conn.log  : {len(conn_rows):,} rows")
    print(f"[+] dns.log   : {len(dns_rows):,} rows")
    print(f"[+] http.log  : {len(http_rows):,} rows")
    print(f"[+] files.log : {len(file_rows):,} rows")

    conn  = analyse_conn_log(conn_rows)
    dns   = analyse_dns_log(dns_rows)
    http  = analyse_http_log(http_rows)
    files = analyse_files_log(file_rows)

    print_report(args.log_dir, conn, dns, http, files, output_file=args.output)


if __name__ == "__main__":
    main()
