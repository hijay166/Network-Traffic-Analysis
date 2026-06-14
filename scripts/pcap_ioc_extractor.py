#!/usr/bin/env python3
"""
pcap_ioc_extractor.py — Automated IOC Extractor from PCAP Files
Author: Tobi Bolaji (@hijay166)

Extracts Indicators of Compromise (IOCs) from PCAP files:
  - External destination IPs
  - DNS queries and suspicious domains
  - HTTP hosts, URIs, User-Agents
  - Suspicious file downloads
  - Beaconing patterns (regular connection intervals)
  - Suspicious port connections

Usage:
    python3 pcap_ioc_extractor.py -f suspicious.pcap
    python3 pcap_ioc_extractor.py -f suspicious.pcap -o report.txt
    python3 pcap_ioc_extractor.py -f suspicious.pcap --vt-key YOUR_KEY
"""

import argparse
import hashlib
import ipaddress
import math
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime

try:
    from scapy.all import rdpcap, IP, TCP, UDP, DNS, DNSQR, DNSRR, Raw
    from scapy.layers.http import HTTPRequest, HTTPResponse
except ImportError:
    print("[!] Scapy not installed. Run: pip install scapy")
    sys.exit(1)

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False


# ── Constants ────────────────────────────────────────────────────────────────

PRIVATE_RANGES = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
]

SUSPICIOUS_PORTS = {
    1337: "Leet/C2",
    4444: "Metasploit Default",
    4445: "Metasploit Alt",
    8080: "Alt HTTP / Possible C2",
    8443: "Alt HTTPS / Possible C2",
    9001: "Tor",
    9050: "Tor SOCKS Proxy",
    31337: "Back Orifice",
    6667: "IRC (C2)",
    6666: "IRC Alt",
}

SUSPICIOUS_USER_AGENTS = [
    "python-requests", "Go-http-client", "curl/", "Wget/",
    "libwww-perl", "Java/", "masscan", "nmap",
    "Mozilla/4.0 (compatible; MSIE 6",  # Very old — common in malware
    "Mozilla/4.0 (compatible; MSIE 7",
]

SUSPICIOUS_EXTENSIONS = [
    ".exe", ".dll", ".bat", ".ps1", ".vbs",
    ".hta", ".jar", ".msi", ".scr", ".pif", ".com"
]

BEACON_THRESHOLD_CONNECTIONS = 10   # Min connections to same IP to consider beaconing
BEACON_JITTER_THRESHOLD = 5.0       # Max std deviation (seconds) to flag as beaconing
DNS_TUNNEL_LENGTH = 50              # DNS labels longer than this are suspicious


# ── Helpers ──────────────────────────────────────────────────────────────────

def is_private(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in PRIVATE_RANGES)
    except ValueError:
        return False


def shannon_entropy(s: str) -> float:
    """Calculate Shannon entropy of a string. High entropy = more random/encoded."""
    if not s:
        return 0.0
    freq = Counter(s)
    length = len(s)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def check_virustotal(ip: str, api_key: str) -> dict:
    if not HAS_REQUESTS or not api_key:
        return {}
    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers={"x-apikey": api_key},
            timeout=10
        )
        if resp.status_code == 200:
            stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            return {
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "total": sum(stats.values()),
            }
    except Exception:
        pass
    return {}


# ── Analyser ─────────────────────────────────────────────────────────────────

class PCAPAnalyser:
    def __init__(self, filepath: str, vt_key: str = None):
        self.filepath = filepath
        self.vt_key = vt_key
        self.packets = []

        # IOC buckets
        self.external_ips = Counter()         # IP → packet count
        self.dns_queries = Counter()          # domain → query count
        self.dns_long_queries = []            # possible tunnelling
        self.http_hosts = Counter()
        self.http_uris = []
        self.http_user_agents = Counter()
        self.suspicious_uas = []
        self.file_downloads = []              # URLs ending in exec extensions
        self.suspicious_port_hits = defaultdict(set)  # port_label → set of IPs
        self.connection_times = defaultdict(list)     # (src,dst,dport) → [timestamps]
        self.beacons = []                     # confirmed beaconing flows
        self.vt_results = {}                  # IP → VT verdict

    # ── Load ─────────────────────────────────────────────────────────────────

    def load(self):
        print(f"[*] Loading: {self.filepath}")
        try:
            self.packets = rdpcap(self.filepath)
            print(f"[+] Loaded {len(self.packets):,} packets")
        except Exception as e:
            print(f"[!] Failed to read PCAP: {e}")
            sys.exit(1)

    # ── Main Analysis ────────────────────────────────────────────────────────

    def analyse(self):
        print("[*] Analysing packets...")

        for pkt in self.packets:
            ts = float(pkt.time)

            # ── IP layer ──────────────────────────────────────────────────
            if not pkt.haslayer(IP):
                continue

            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst

            # Track external IPs
            for ip in (src_ip, dst_ip):
                if not is_private(ip):
                    self.external_ips[ip] += 1

            # ── DNS ───────────────────────────────────────────────────────
            if pkt.haslayer(DNS):
                if pkt.haslayer(DNSQR):
                    try:
                        qname = pkt[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
                        if qname:
                            self.dns_queries[qname] += 1

                            # Long subdomain = possible DNS tunnelling
                            label = qname.split(".")[0]
                            if len(label) > DNS_TUNNEL_LENGTH:
                                entropy = shannon_entropy(label)
                                self.dns_long_queries.append({
                                    "domain": qname,
                                    "label_len": len(label),
                                    "entropy": round(entropy, 2),
                                    "src": src_ip,
                                })
                    except Exception:
                        pass

            # ── HTTP (Raw layer inspection) ───────────────────────────────
            if pkt.haslayer(TCP) and pkt.haslayer(Raw):
                try:
                    payload = pkt[Raw].load.decode("utf-8", errors="ignore")

                    if payload.startswith(("GET ", "POST ", "PUT ", "HEAD ", "DELETE ")):
                        lines = payload.split("\r\n")
                        method_line = lines[0]
                        parts = method_line.split(" ")
                        uri = parts[1] if len(parts) > 1 else ""

                        host = ua = ""
                        for line in lines[1:]:
                            ll = line.lower()
                            if ll.startswith("host:"):
                                host = line.split(":", 1)[1].strip()
                            elif ll.startswith("user-agent:"):
                                ua = line.split(":", 1)[1].strip()

                        if host:
                            self.http_hosts[host] += 1
                        if uri:
                            full_url = f"http://{host}{uri}"
                            self.http_uris.append(full_url)
                            # Flag executable downloads
                            if any(uri.lower().endswith(ext) for ext in SUSPICIOUS_EXTENSIONS):
                                self.file_downloads.append({
                                    "url": full_url,
                                    "src": src_ip,
                                    "dst": dst_ip,
                                })
                        if ua:
                            self.http_user_agents[ua] += 1
                            if any(s.lower() in ua.lower() for s in SUSPICIOUS_USER_AGENTS):
                                if ua not in self.suspicious_uas:
                                    self.suspicious_uas.append(ua)
                except Exception:
                    pass

            # ── TCP suspicious ports ──────────────────────────────────────
            if pkt.haslayer(TCP):
                dport = pkt[TCP].dport
                if dport in SUSPICIOUS_PORTS and not is_private(dst_ip):
                    label = SUSPICIOUS_PORTS[dport]
                    self.suspicious_port_hits[label].add(f"{src_ip} → {dst_ip}:{dport}")

                # Track connection timestamps for beacon detection
                if pkt[TCP].flags == 2:  # SYN only
                    flow = (src_ip, dst_ip, dport)
                    self.connection_times[flow].append(ts)

        self._detect_beaconing()

    # ── Beacon Detection ─────────────────────────────────────────────────────

    def _detect_beaconing(self):
        """Flag flows with regular, low-jitter connection intervals."""
        for (src, dst, dport), timestamps in self.connection_times.items():
            if len(timestamps) < BEACON_THRESHOLD_CONNECTIONS:
                continue
            if is_private(dst):
                continue

            timestamps.sort()
            intervals = [timestamps[i+1] - timestamps[i] for i in range(len(timestamps)-1)]
            if not intervals:
                continue

            avg = statistics.mean(intervals)
            stdev = statistics.stdev(intervals) if len(intervals) > 1 else 0

            # Low jitter + regular interval = beaconing
            if stdev < BEACON_JITTER_THRESHOLD and 5 < avg < 3600:
                self.beacons.append({
                    "src": src,
                    "dst": dst,
                    "dport": dport,
                    "connections": len(timestamps),
                    "avg_interval_s": round(avg, 1),
                    "jitter_s": round(stdev, 1),
                    "confidence": "HIGH" if stdev < 2 else "MEDIUM",
                })

    # ── VirusTotal Enrichment ─────────────────────────────────────────────────

    def enrich_with_virustotal(self):
        if not self.vt_key:
            return
        print("[*] Querying VirusTotal for top external IPs...")
        import time
        for ip, _ in self.external_ips.most_common(10):
            result = check_virustotal(ip, self.vt_key)
            if result:
                self.vt_results[ip] = result
            time.sleep(16)  # Free tier: 4 req/min

    # ── Report ────────────────────────────────────────────────────────────────

    def report(self, output_file: str = None) -> str:
        lines = []

        def add(line=""):
            lines.append(line)

        add("=" * 68)
        add("  PCAP IOC EXTRACTION REPORT")
        add(f"  File    : {self.filepath}")
        add(f"  Date    : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        add(f"  Packets : {len(self.packets):,}")
        add("=" * 68)

        # ── Beaconing ─────────────────────────────────────────────────────
        if self.beacons:
            add("\n[!] BEACONING DETECTED — POSSIBLE C2")
            add("-" * 45)
            for b in sorted(self.beacons, key=lambda x: x["connections"], reverse=True):
                conf_icon = "🔴" if b["confidence"] == "HIGH" else "🟠"
                add(f"  {conf_icon} {b['src']} → {b['dst']}:{b['dport']}")
                add(f"     Connections : {b['connections']}")
                add(f"     Avg interval: {b['avg_interval_s']}s  (jitter: ±{b['jitter_s']}s)")
                add(f"     Confidence  : {b['confidence']}")
                vt = self.vt_results.get(b["dst"], {})
                if vt.get("malicious", 0) > 0:
                    add(f"     VirusTotal  : ⚠️  {vt['malicious']}/{vt['total']} MALICIOUS")
        else:
            add("\n[+] No beaconing patterns detected.")

        # ── External IPs ──────────────────────────────────────────────────
        add("\n[+] TOP EXTERNAL IPs")
        add("-" * 45)
        add(f"  {'IP Address':<22} {'Packets':>8}  {'VT Result'}")
        add(f"  {'-'*55}")
        for ip, count in self.external_ips.most_common(20):
            vt = self.vt_results.get(ip, {})
            vt_str = ""
            if vt.get("malicious", 0) > 0:
                vt_str = f"  ⚠️  {vt['malicious']}/{vt['total']} MALICIOUS"
            elif vt:
                vt_str = "  ✅ Clean"
            add(f"  {ip:<22} {count:>8}{vt_str}")

        # ── DNS Queries ───────────────────────────────────────────────────
        add("\n[+] TOP DNS QUERIES")
        add("-" * 45)
        for domain, count in self.dns_queries.most_common(20):
            add(f"  {count:>6}x  {domain}")

        # ── DNS Tunnelling ────────────────────────────────────────────────
        if self.dns_long_queries:
            add(f"\n[!] POSSIBLE DNS TUNNELLING ({len(self.dns_long_queries)} long queries)")
            add("-" * 45)
            for q in self.dns_long_queries[:10]:
                add(f"  ⚠️  Length:{q['label_len']}  Entropy:{q['entropy']}  Src:{q['src']}")
                add(f"     {q['domain'][:80]}")

        # ── HTTP Hosts ────────────────────────────────────────────────────
        if self.http_hosts:
            add("\n[+] HTTP HOSTS CONTACTED")
            add("-" * 45)
            for host, count in self.http_hosts.most_common(15):
                add(f"  {count:>6}x  {host}")

        # ── Suspicious User-Agents ────────────────────────────────────────
        if self.suspicious_uas:
            add(f"\n[!] SUSPICIOUS USER-AGENTS")
            add("-" * 45)
            for ua in self.suspicious_uas:
                add(f"  ⚠️  {ua}")

        # ── File Downloads ────────────────────────────────────────────────
        if self.file_downloads:
            add(f"\n[!] SUSPICIOUS FILE DOWNLOADS ({len(self.file_downloads)})")
            add("-" * 45)
            for dl in self.file_downloads:
                add(f"  🔴 {dl['url']}")
                add(f"     {dl['src']} → {dl['dst']}")

        # ── Suspicious Ports ──────────────────────────────────────────────
        if self.suspicious_port_hits:
            add("\n[!] SUSPICIOUS PORT ACTIVITY")
            add("-" * 45)
            for label, connections in self.suspicious_port_hits.items():
                add(f"  [{label}]")
                for conn in list(connections)[:5]:
                    add(f"    • {conn}")

        add("\n" + "=" * 68)
        add("  END OF REPORT — Tobi Bolaji (@hijay166)")
        add("=" * 68)

        output = "\n".join(lines)
        print(output)

        if output_file:
            with open(output_file, "w") as f:
                f.write(output)
            print(f"\n[+] Report saved → {output_file}")

        return output


# ── CLI Entry Point ──────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="PCAP IOC Extractor — Tobi Bolaji (@hijay166)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 pcap_ioc_extractor.py -f capture.pcap
  python3 pcap_ioc_extractor.py -f capture.pcap -o report.txt
  python3 pcap_ioc_extractor.py -f capture.pcap --vt-key abc123 -o report.txt
        """
    )
    parser.add_argument("-f", "--file", required=True, help="Path to PCAP file")
    parser.add_argument("-o", "--output", help="Save report to file")
    parser.add_argument("--vt-key", help="VirusTotal API key for IP enrichment")

    args = parser.parse_args()

    analyser = PCAPAnalyser(filepath=args.file, vt_key=args.vt_key)
    analyser.load()
    analyser.analyse()

    if args.vt_key:
        analyser.enrich_with_virustotal()

    analyser.report(output_file=args.output)


if __name__ == "__main__":
    main()
