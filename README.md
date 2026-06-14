# Network-Traffic-Analysis
Network Traffic Analysis Lab 


# 🦈 Network Traffic Analysis Lab

> Hands-on analysis of malicious PCAP files using Wireshark, Zeek, and Suricata. Covers C2 identification, DNS tunnelling, malware callbacks, and network IOC extraction. All techniques mapped to MITRE ATT&CK.

**Author:** Tobi Bolaji (@hijay166)  
**Role:** SOC Analyst | Penetration Tester | MSc Cybersecurity  
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Tobi_Bolaji-blue?style=flat&logo=linkedin)](https://linkedin.com/in/tobi-bolaji-0861b218b/)
[![GitHub](https://img.shields.io/badge/GitHub-hijay166-black?style=flat&logo=github)](https://github.com/hijay166)

---

## 📁 Repository Structure

```
network-traffic-analysis/
├── README.md
├── methodology.md                        ← Full analysis methodology
├── analysis/
│   ├── c2-callback-analysis.md           ← Emotet-style C2 beacon analysis
│   ├── dns-tunnelling-analysis.md        ← DNS tunnelling detection walkthrough
│   └── malware-pcap-analysis.md          ← Full malware traffic case study
├── scripts/
│   ├── pcap_ioc_extractor.py             ← Extract IOCs from PCAP automatically
│   └── zeek_log_parser.py                ← Parse and enrich Zeek conn.log
├── zeek-scripts/
│   └── detect-beaconing.zeek             ← Custom Zeek script for C2 beacon detection
└── suricata-rules/
    └── custom-malware.rules              ← Custom Suricata IDS signatures
```

---

## 🛠️ Tools Used

| Tool | Purpose |
|------|---------|
| **Wireshark** | Interactive PCAP analysis and protocol dissection |
| **Zeek (Bro)** | Network behaviour analysis and custom scripting |
| **Suricata** | IDS/IPS rule-based traffic detection |
| **tcpdump** | Command-line packet capture |
| **tshark** | CLI version of Wireshark for scripted analysis |
| **NetworkMiner** | Passive network forensics and file carving |
| **Python / Scapy** | Custom packet analysis and IOC extraction |

---

## 🔍 Quick Start Analysis

### Step 1 — Initial PCAP Overview

```bash
# Basic file stats
capinfos suspicious.pcap

# Protocol hierarchy
tshark -r suspicious.pcap -q -z io,phs

# All TCP conversations (top talkers)
tshark -r suspicious.pcap -q -z conv,tcp | head -30

# All DNS queries made
tshark -r suspicious.pcap -Y "dns.flags.response == 0" \
  -T fields -e dns.qry.name | sort | uniq -c | sort -rn
```

### Step 2 — HTTP/HTTPS Traffic

```bash
# Extract all HTTP requests with host, URI, and User-Agent
tshark -r suspicious.pcap -Y "http.request" -T fields \
  -e ip.src -e ip.dst -e http.host \
  -e http.request.uri -e http.user_agent | column -t

# Export all HTTP objects (files, executables, scripts)
tshark -r suspicious.pcap --export-objects http,./extracted_files/

# Look for suspicious file downloads
tshark -r suspicious.pcap -Y "http.request.uri matches \"\.(exe|dll|ps1|bat|vbs|hta)\"" \
  -T fields -e ip.src -e ip.dst -e http.host -e http.request.uri
```

### Step 3 — Identify C2 Beaconing

```bash
# Find regular connections to same external IP (beaconing)
tshark -r suspicious.pcap -Y "tcp.flags.syn == 1 and tcp.flags.ack == 0" \
  -T fields -e ip.src -e ip.dst -e tcp.dstport -e frame.time | \
  awk '{print $2}' | sort | uniq -c | sort -rn | head -20

# Connections on unusual ports
tshark -r suspicious.pcap -Y "tcp.dstport == 4444 or tcp.dstport == 1337 \
  or tcp.dstport == 8080 or tcp.dstport == 9001" \
  -T fields -e ip.src -e ip.dst -e tcp.dstport
```

### Step 4 — DNS Tunnelling Detection

```bash
# Find unusually long DNS queries (>50 chars = suspicious)
tshark -r suspicious.pcap -Y "dns.flags.response == 0" \
  -T fields -e dns.qry.name | \
  awk 'length($0) > 50 {print length($0), $0}' | sort -rn

# Count DNS TXT record queries (high volume = tunnelling)
tshark -r suspicious.pcap -Y "dns.qry.type == 16" \
  -T fields -e ip.src -e dns.qry.name | \
  sort | uniq -c | sort -rn
```

---

## 🔑 Key Detections Demonstrated

| Technique | MITRE | Detection Method | Confidence |
|-----------|-------|-----------------|------------|
| C2 Beaconing | T1071.001 | Statistical interval analysis | High |
| DNS Tunnelling | T1071.004 | Query length + entropy analysis | High |
| Malware Download | T1105 | HTTP GET for executables | High |
| Data Exfiltration | T1048 | Large outbound DNS TXT records | Medium |
| Port Scanning | T1046 | SYN sweep pattern detection | High |
| Pass-the-Hash | T1550.002 | NTLM over SMB analysis | Medium |
| Lateral Movement | T1021 | Internal RDP/SMB spike | Medium |

---

## 📊 Case Study: Emotet-style Infection

### Infection Chain

```
[1] User receives phishing email with malicious Word attachment
        ↓
[2] User opens doc → macro executes PowerShell
        ↓
[3] PowerShell downloads payload from 185.220.x.x:80
        ↓
[4] Payload beacons to C2 103.x.x.x:8080 every ~60 seconds
        ↓
[5] C2 sends encoded commands via HTTP POST body
        ↓
[6] Pre-exfiltration: 47MB uploaded to 45.x.x.x via FTP
```

### IOCs Extracted

| Type | Indicator |
|------|-----------|
| C2 IP | `185.220.x.x` (Tor exit node) |
| Download URL | `http://bad-site.xyz/update.exe` |
| User-Agent | `Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.1)` |
| Payload hash (SHA256) | `a3f5b8c1d2e4f6a8b0c2d4e6f8a0b2c4d6e8f0a2b4c6d8e0f2a4b6c8d0e2f4a6` |
| Exfil destination | `45.x.x.x:21` (FTP) |
| Beacon interval | Every 60 seconds (±3s jitter) |

---

## 📌 Connect

- 🐙 GitHub: [github.com/hijay166](https://github.com/hijay166)
- 💼 LinkedIn: [linkedin.com/in/tobi-bolaji-0861b218b](https://linkedin.com/in/tobi-bolaji-0861b218b/)

---

## ⚠️ Legal Notice

All PCAP samples analysed in this lab are either self-generated in an isolated lab environment or sourced from public repositories (malware-traffic-analysis.net, PCAPdroid). Never capture or analyse network traffic without authorisation.
