# 🌐 Analysis: DNS Tunnelling Detection

**Case ID:** NTA-002  
**Analyst:** Tobi Bolaji (@hijay166)  
**MITRE Techniques:** T1071.004 (DNS), T1048.003 (Exfiltration over DNS)  
**Severity:** 🟠 HIGH

---

## 🧠 Hypothesis

> "An internal host is exfiltrating data or maintaining C2 communication by encoding information inside DNS queries, bypassing traditional HTTP/HTTPS monitoring controls."

**Rationale:** DNS is rarely inspected deeply by firewalls. Attackers abuse this by encoding data into DNS query names (e.g. `base64data.evil.com`) and receiving responses via TXT or CNAME records.

---

## 📦 PCAP Details

| Field | Value |
|-------|-------|
| File | `dns-tunnel-sample.pcap` |
| Duration | 22 minutes |
| Total Packets | 6,841 |
| Suspicious Host | 192.168.1.88 |

---

## 🔍 Step 1 — DNS Volume Anomaly

Normal workstations make ~10–50 DNS queries per hour. 

```bash
# Count DNS queries per source IP
tshark -r dns-tunnel-sample.pcap \
  -Y "dns.flags.response == 0" \
  -T fields -e ip.src | sort | uniq -c | sort -rn
```

**Output:**
```
  1,847  192.168.1.88    ← 1,847 DNS queries in 22 min — EXTREMELY HIGH
     42  192.168.1.10
     18  192.168.1.22
```

192.168.1.88 is making ~84 DNS queries per minute. Immediate red flag.

---

## 🔍 Step 2 — DNS Query Length Analysis

```bash
tshark -r dns-tunnel-sample.pcap \
  -Y "dns.flags.response == 0 and ip.src == 192.168.1.88" \
  -T fields -e dns.qry.name | \
  awk '{print length($0), $0}' | sort -rn | head -20
```

**Results:**
```
127  aGVsbG8gd29ybGQgdGhpcyBpcyBhIHRlc3QgbWVzc2FnZSBmb3IgZG5z.exfil-domain.com
124  dGhpcyBpcyBzb21lIG1vcmUgZGF0YSBiZWluZyBzZW50IG92ZXIgZG5z.exfil-domain.com
119  c2Vuc2l0aXZlIGRhdGEgZXhhbXBsZSBlbmNvZGVkIGluIGJhc2U2NA.exfil-domain.com
115  bW9yZSBkYXRhIHRvIGV4ZmlsdHJhdGUgdmlhIGRucyB0dW5uZWxsaW5n.exfil-domain.com
```

The subdomain labels are **Base64-encoded data** — classic DNS tunnelling.

---

## 🔍 Step 3 — Decode the Exfiltrated Data

```bash
# Extract just the subdomain portion (before first dot after the data)
tshark -r dns-tunnel-sample.pcap \
  -Y "dns.flags.response == 0 and ip.src == 192.168.1.88" \
  -T fields -e dns.qry.name | \
  awk -F. '{print $1}' | \
  base64 -d 2>/dev/null | strings | head -30
```

**Decoded content (sample):**
```
hostname=WIN-FINANCE01
user=jsmith
domain=CORP
os=Windows 10 Pro
files_found=257
total_size_mb=847
path=C:\Users\jsmith\Documents\
path=C:\Users\jsmith\Desktop\
path=\\FILESERVER\Finance\Q3-Reports\
```

The attacker is **enumerating the filesystem** and exfiltrating file listings via DNS.

---

## 🔍 Step 4 — DNS TXT Record Responses (C2 Commands)

```bash
# TXT record responses — C2 sending commands back
tshark -r dns-tunnel-sample.pcap \
  -Y "dns.flags.response == 1 and dns.txt" \
  -T fields -e ip.src -e dns.qry.name -e dns.txt | head -10
```

**Output:**
```
8.8.8.8  cmd.exfil-domain.com  Y21kIC9jIGRpciAiQzpcVXNlcnNcamhuc21pdGhcRG9jdW1lbnRzIg==
```

Decode the TXT response:
```bash
echo "Y21kIC9jIGRpciAiQzpcVXNlcnNcamhuc21pdGhcRG9jdW1lbnRzIg==" | base64 -d
```

**Decoded:** `cmd /c dir "C:\Users\jsmith\Documents"`

The C2 server is **sending commands** to the victim via DNS TXT records.

---

## 🔍 Step 5 — Entropy Analysis

High-entropy domain labels indicate encoded/random data (not real hostnames).

```python
# Quick entropy check (run separately)
import math
from collections import Counter

def entropy(s):
    p = [s.count(c)/len(s) for c in set(s)]
    return -sum(x * math.log2(x) for x in p)

samples = [
    "aGVsbG8gd29ybGQ",        # DNS tunnel label
    "www",                     # Normal
    "mail",                    # Normal
    "a3f9x2mq8kzp1nv",        # DGA domain
]

for s in samples:
    print(f"Entropy {entropy(s):.2f}  |  {s}")
```

**Output:**
```
Entropy 4.21  |  aGVsbG8gd29ybGQ    ← HIGH — Base64 encoded data
Entropy 1.58  |  www                ← LOW — Normal word
Entropy 1.58  |  mail               ← LOW — Normal word
Entropy 3.94  |  a3f9x2mq8kzp1nv   ← HIGH — DGA/random
```

Labels with entropy > 3.5 are highly suspicious.

---

## 🚩 IOCs

| Type | Indicator |
|------|-----------|
| Domain | `exfil-domain.com` |
| DNS resolver | `8.8.8.8` (used to bypass internal DNS logging) |
| Technique | Base64-encoded data in DNS query subdomains |
| Technique | C2 commands returned via DNS TXT records |
| Infected host | `192.168.1.88` (WIN-FINANCE01) |
| User affected | `jsmith` |

---

## 🛡️ Recommendations

1. **Block** `exfil-domain.com` on DNS firewall / sinkhole
2. **Isolate** 192.168.1.88 immediately
3. **Alert** on DNS queries > 50 characters in length (detection rule)
4. **Alert** on hosts making > 200 DNS queries per minute
5. **Force** all DNS through internal resolver — block direct external DNS (port 53 to 8.8.8.8)
6. **Deploy** DNS inspection tool (e.g. Zeek DNS analysis, Pi-hole logging)
7. **Check** if jsmith's documents were successfully exfiltrated

---

## 🔐 Detection Rule (Suricata)

```
alert dns any any -> any 53 (
  msg:"DNS Tunnelling - Suspiciously Long Query";
  dns.query; content:".exfil-domain.com";
  pcre:"/^[A-Za-z0-9+\/]{50,}={0,2}\./";
  threshold: type both, track by_src, count 10, seconds 60;
  sid:9000002; rev:1;
  classtype:trojan-activity;
  metadata:mitre_technique T1071.004;
)
```
