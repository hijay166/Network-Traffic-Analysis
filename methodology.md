# 🧠 Network Traffic Analysis — Methodology Guide

> This document defines the step-by-step methodology used for every PCAP analysis in this lab. It follows the SANS Network Forensics framework and is designed to be repeatable and thorough.

**Author:** Tobi Bolaji (@hijay166)

---

## Phase 1 — Preparation

Before opening any PCAP, set up your environment:

```bash
# Create a working directory for the case
mkdir -p ~/cases/CASE-$(date +%Y%m%d)/{pcaps,extracted,zeek-logs,notes,iocs}
cd ~/cases/CASE-$(date +%Y%m%d)

# Copy PCAP to working dir (never work on originals)
cp /path/to/suspicious.pcap ./pcaps/
sha256sum ./pcaps/suspicious.pcap > ./pcaps/suspicious.pcap.sha256
echo "Hash recorded for evidence integrity"
```

---

## Phase 2 — Initial Triage (5 minutes)

Get a quick picture before deep diving.

```bash
# File metadata and stats
capinfos suspicious.pcap

# What protocols are present?
tshark -r suspicious.pcap -q -z io,phs

# How many unique IPs are talking?
tshark -r suspicious.pcap -T fields -e ip.src -e ip.dst \
  | tr '\t' '\n' | sort -u | wc -l

# Top conversations by packet count
tshark -r suspicious.pcap -q -z conv,tcp

# Timeline — when did the capture start/end?
tshark -r suspicious.pcap -T fields -e frame.time | head -1
tshark -r suspicious.pcap -T fields -e frame.time | tail -1
```

**Triage Questions:**
- [ ] How long is the capture? (minutes vs hours changes urgency)
- [ ] What protocols dominate? (unexpected = suspicious)
- [ ] Are there external IPs communicating with internal hosts?
- [ ] Is there any encrypted traffic on non-standard ports?

---

## Phase 3 — Network Mapping

Identify every host and its role.

```bash
# All unique IPs
tshark -r suspicious.pcap -T fields -e ip.src | sort -u > ./notes/all_ips.txt

# ARP table (who is who on LAN)
tshark -r suspicious.pcap -Y "arp" -T fields \
  -e arp.src.proto_ipv4 -e arp.src.hw_mac | sort -u

# DNS resolution map (IP → hostname)
tshark -r suspicious.pcap -Y "dns.flags.response == 1 and dns.a" \
  -T fields -e dns.a -e dns.qry.name | sort -u > ./notes/dns_map.txt

# DHCP leases (hostname → IP)
tshark -r suspicious.pcap -Y "dhcp.option.hostname" \
  -T fields -e ip.src -e dhcp.option.hostname | sort -u
```

---

## Phase 4 — DNS Analysis

DNS is often the first sign of malicious activity.

```bash
# All unique domains queried
tshark -r suspicious.pcap -Y "dns.flags.response == 0" \
  -T fields -e dns.qry.name | sort -u > ./notes/all_domains.txt

# Long domain queries (>50 chars) — DNS tunnelling indicator
tshark -r suspicious.pcap -Y "dns.flags.response == 0" \
  -T fields -e ip.src -e dns.qry.name | \
  awk '{if(length($2) > 50) print length($2), $0}' | sort -rn

# High-frequency DNS to same domain (C2 check-in)
tshark -r suspicious.pcap -Y "dns.flags.response == 0" \
  -T fields -e dns.qry.name | \
  awk -F. '{print $(NF-1)"."$NF}' | sort | uniq -c | sort -rn | head -20

# DNS TXT queries (data exfil via DNS)
tshark -r suspicious.pcap -Y "dns.qry.type == 16" \
  -T fields -e ip.src -e dns.qry.name

# NXDOMAIN responses (DGA detection — high NXDOMAIN = algorithm-generated domains)
tshark -r suspicious.pcap -Y "dns.flags.rcode == 3" \
  -T fields -e dns.qry.name | wc -l
```

**Red Flags:**
- Domains >50 characters in length
- High-entropy domain names (random-looking: `a3k9x2mq.evil.com`)
- Many NXDOMAIN responses (Domain Generation Algorithm activity)
- TXT record queries at scale
- DNS to unusual resolvers (not 8.8.8.8, 1.1.1.1, or your DHCP-assigned DNS)

---

## Phase 5 — HTTP/HTTPS Analysis

```bash
# All HTTP GET requests
tshark -r suspicious.pcap -Y "http.request.method == GET" \
  -T fields -e ip.src -e ip.dst -e http.host -e http.request.uri \
  -e http.user_agent

# All HTTP POST requests (data being sent out)
tshark -r suspicious.pcap -Y "http.request.method == POST" \
  -T fields -e ip.src -e ip.dst -e http.host \
  -e http.request.uri -e http.file_data

# Suspicious User-Agents
tshark -r suspicious.pcap -Y "http.user_agent" \
  -T fields -e ip.src -e http.user_agent | sort | uniq -c | sort -rn

# HTTP responses with executable content types
tshark -r suspicious.pcap \
  -Y 'http.content_type contains "application/octet-stream" or http.content_type contains "application/x-dosexec"' \
  -T fields -e ip.src -e ip.dst -e http.request.uri -e http.content_type

# Export all HTTP objects (files transferred)
mkdir -p ./extracted/http_objects
tshark -r suspicious.pcap --export-objects http,./extracted/http_objects/
ls -lah ./extracted/http_objects/

# Hash all extracted files for VT lookup
for f in ./extracted/http_objects/*; do
  echo "$(sha256sum "$f") | $(file "$f")"
done
```

---

## Phase 6 — Beaconing Detection

Beaconing is regular/periodic outbound connections — a key C2 indicator.

```bash
# Get all outbound SYN packets (connection attempts to external IPs)
tshark -r suspicious.pcap \
  -Y "tcp.flags.syn == 1 and tcp.flags.ack == 0" \
  -T fields -e frame.time_epoch -e ip.src -e ip.dst -e tcp.dstport \
  > ./notes/syn_packets.txt

# Run beacon detector script
python3 ../scripts/pcap_ioc_extractor.py -f suspicious.pcap

# Using Zeek for beaconing analysis
zeek -r suspicious.pcap ../zeek-scripts/detect-beaconing.zeek
cat beaconing.log
```

**Beaconing Indicators:**
- Same source → destination IP/port pair connecting every N seconds
- Low jitter (variation of <5 seconds in connection interval)
- Connections outside business hours
- Process making connections is not a browser/mail client

---

## Phase 7 — IOC Extraction and Reporting

```bash
# Extract all IOCs automatically
python3 ../scripts/pcap_ioc_extractor.py \
  -f suspicious.pcap \
  -o ./iocs/ioc_report.txt \
  --vt-key YOUR_API_KEY

# Parse Zeek logs for enriched data
zeek -r suspicious.pcap
python3 ../scripts/zeek_log_parser.py \
  --log-dir . \
  --output ./notes/zeek_summary.txt

# Run Suricata against the PCAP
suricata -r suspicious.pcap \
  -S ../suricata-rules/custom-malware.rules \
  -l ./suricata-output/
cat ./suricata-output/fast.log
```

---

## Phase 8 — Documentation

Every analysis must be documented with:

```
Case ID       : CASE-YYYYMMDD-001
Analyst       : Tobi Bolaji
Date          : 
PCAP File     : suspicious.pcap
SHA256        : 
Duration      : 
Total Packets : 
Total Hosts   : 

FINDINGS SUMMARY
----------------
[Describe what was found, what the attacker did, in chronological order]

IOCs
----
IPs      : 
Domains  : 
URLs     : 
Hashes   : 
UA Strings:

MITRE ATT&CK TECHNIQUES
------------------------
[List all observed techniques with IDs]

RECOMMENDATIONS
---------------
[What should be blocked, patched, or investigated further]
```

---

## Quick Reference — Common tshark Filters

```bash
# HTTP only
tshark -r file.pcap -Y "http"

# DNS only
tshark -r file.pcap -Y "dns"

# FTP traffic
tshark -r file.pcap -Y "ftp or ftp-data"

# ICMP (ping sweeps, tunnelling)
tshark -r file.pcap -Y "icmp"

# SMB (lateral movement)
tshark -r file.pcap -Y "smb or smb2"

# Non-standard ports (suspicious)
tshark -r file.pcap -Y "tcp.dstport > 1024 and not tcp.dstport in {8080 8443 443 80}"

# Large packets (exfiltration)
tshark -r file.pcap -Y "frame.len > 1400"

# Specific IP
tshark -r file.pcap -Y "ip.addr == 185.220.1.1"

# IP range
tshark -r file.pcap -Y "ip.addr >= 10.0.0.0 and ip.addr <= 10.0.0.255"
```
