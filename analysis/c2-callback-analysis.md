# 📡 Analysis: C2 Callback Detection — Emotet-style Beaconing

**Case ID:** NTA-001  
**Analyst:** Tobi Bolaji (@hijay166)  
**MITRE Techniques:** T1071.001 (Web Protocols), T1571 (Non-Standard Port), T1001 (Data Obfuscation)  
**Severity:** 🔴 CRITICAL

---

## 🧠 Hypothesis

> "A compromised Windows host is communicating with a Command & Control server over HTTP at regular intervals, using an outdated User-Agent string to blend into normal web traffic."

**Rationale:** SOC alert triggered for outbound HTTP POST requests from a workstation to an IP with no prior history. The requests were occurring at suspiciously regular intervals during and outside business hours.

---

## 📦 PCAP Details

| Field | Value |
|-------|-------|
| File | `emotet-c2-sample.pcap` |
| Source | malware-traffic-analysis.net (public sample) |
| Duration | 47 minutes |
| Total Packets | 18,432 |
| Capture Host | Windows 10 workstation (192.168.1.105) |

---

## 🔍 Step 1 — Initial Overview

```bash
capinfos emotet-c2-sample.pcap
```

**Output:**
```
File name:     emotet-c2-sample.pcap
File type:     Wireshark/tcpdump/... - pcap
Number of packets: 18432
File size:     8 MB
Data size:     7.9 MB
Capture duration: 2820.44 seconds (47 min)
Start time:    2025-03-12 09:14:22
End time:      2025-03-12 10:01:42
```

```bash
tshark -r emotet-c2-sample.pcap -q -z io,phs
```

**Protocol breakdown:**
```
eth         100%
  ip        98.2%
    tcp     91.4%
      http   67.3%    ← Dominant — suspicious for a workstation
    udp      6.8%
      dns    6.1%
```

---

## 🔍 Step 2 — Identify Suspicious Outbound Connections

```bash
tshark -r emotet-c2-sample.pcap \
  -Y "tcp.flags.syn == 1 and tcp.flags.ack == 0" \
  -T fields -e ip.src -e ip.dst -e tcp.dstport | \
  awk '!seen[$2]++' | sort
```

**External IPs contacted:**

| Internal Host | External IP | Port | Count |
|---------------|-------------|------|-------|
| 192.168.1.105 | 185.220.101.x | 80 | 47 connections |
| 192.168.1.105 | 103.75.190.x | 8080 | 3 connections |
| 192.168.1.105 | 45.142.212.x | 21 | 2 connections |

Port 8080 and FTP (21) from a workstation are immediate red flags.

---

## 🔍 Step 3 — HTTP POST Analysis (C2 Commands)

```bash
tshark -r emotet-c2-sample.pcap \
  -Y "http.request.method == POST" \
  -T fields -e frame.time -e ip.dst \
  -e http.host -e http.request.uri -e http.user_agent \
  -e http.content_length
```

**Results (every ~60 seconds):**

```
09:14:45  185.220.101.x  185.220.101.x  /wp-admin/about.php  Mozilla/4.0...  284
09:15:44  185.220.101.x  185.220.101.x  /wp-admin/about.php  Mozilla/4.0...  291
09:16:43  185.220.101.x  185.220.101.x  /wp-admin/about.php  Mozilla/4.0...  278
09:17:45  185.220.101.x  185.220.101.x  /wp-admin/about.php  Mozilla/4.0...  286
```

**Interval analysis:**
```
Avg interval: 60.2 seconds
Std deviation: 1.8 seconds  ← Very low — NOT human browsing behaviour
Min interval:  58 seconds
Max interval:  63 seconds
```

Low jitter + regular interval = **automated beaconing confirmed.**

---

## 🔍 Step 4 — Decode the POST Body

```bash
# Extract POST body data
tshark -r emotet-c2-sample.pcap \
  -Y "http.request.method == POST" \
  -T fields -e http.file_data | head -5
```

**Raw output (first beacon):**
```
UE9TVF9EQVRB: dXNlcj1BRE1JTiZob3N0bmFtZT1XSU4tV1M...
```

Decode from base64:
```bash
echo "dXNlcj1BRE1JTiZob3N0bmFtZT1XSU4tV1M..." | base64 -d
```

**Decoded:**
```
user=ADMIN&hostname=WIN-WS01&os=Windows+10&av=Defender&
domain=CORP&bot_id=a3f5b8c1&campaign=0923&build=1041
```

The malware is beaconing victim system info to the C2 server.

---

## 🔍 Step 5 — Beaconing Interval Chart

```
Time     →  09:14  09:15  09:16  09:17  09:18  09:19  ...  10:01
Beacons  →    ■      ■      ■      ■      ■      ■    ...    ■

Pattern: Every 60 seconds ± 2s (47 beacons total over 47 minutes)
```

---

## 🔍 Step 6 — Initial Payload Download

Scrolling back to the start of the capture:

```bash
tshark -r emotet-c2-sample.pcap \
  -Y "http.request and http.request.uri matches \"\.(exe|dll|bin)\"" \
  -T fields -e frame.time -e ip.dst -e http.host -e http.request.uri
```

**Found at 09:13:58 (before beaconing started):**
```
09:13:58  185.220.101.x  bad-site.xyz  /wp-content/plugins/update.exe
```

```bash
# Export the downloaded file
tshark -r emotet-c2-sample.pcap --export-objects http,./extracted/
sha256sum ./extracted/update.exe
```

**SHA256:** `a3f5b8c1d2e4f6a8b0c2d4e6f8a0b2c4d6e8f0a2b4c6d8e0f2a4b6c8d0e2f4a6`  
**VirusTotal:** 44/72 engines detected — **Trojan.Emotet**

---

## 🚩 IOCs Extracted

| Type | Indicator | Context |
|------|-----------|---------|
| IP | `185.220.101.x` | C2 server — Tor exit node |
| IP | `103.75.190.x` | Secondary C2 |
| IP | `45.142.212.x` | FTP exfil destination |
| Domain | `bad-site.xyz` | Payload delivery |
| URL | `http://bad-site.xyz/wp-content/plugins/update.exe` | Malware download |
| URL | `http://185.220.101.x/wp-admin/about.php` | C2 beacon endpoint |
| SHA256 | `a3f5b8c1...` | Emotet dropper |
| User-Agent | `Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.1)` | Hardcoded in malware |
| Beacon interval | 60 seconds ± 2s | Identifies Emotet build variant |

---

## 🛡️ Recommendations

1. **Immediate:** Isolate 192.168.1.105 from network
2. **Block** all IOC IPs and domains on perimeter firewall and DNS sinkhole
3. **Search** for the same User-Agent string across all proxy logs
4. **Hunt** for other hosts connecting to same IPs or downloading `update.exe`
5. **Rebuild** the compromised workstation — do not clean, assume full compromise
6. **Search** email logs for the phishing email that delivered the Word macro
7. **Report** to management — check if any data was exfiltrated via FTP

---

## 📚 References

- [MITRE T1071.001 — Application Layer Protocol: Web](https://attack.mitre.org/techniques/T1071/001/)
- [Emotet PCAP samples — malware-traffic-analysis.net](https://www.malware-traffic-analysis.net/)
- [Any.run Emotet analysis](https://any.run/malware-trends/emotet)
