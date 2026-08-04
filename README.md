# 🔎 SIEM Threat Detection & Log Correlation Using Splunk

## 📌 Project Overview

This project simulates a real-world **SOC Analyst detection engineering workflow** by analyzing two critical log sources — **DNS logs** and **HTTP logs** — inside Splunk. The goal is to move beyond single-log analysis and demonstrate the ability to correlate telemetry across multiple sources to detect network-level and application-level threats, the way a Tier 1/2 SOC analyst would during real incident triage.

Using SPL (Search Processing Language), this project ingests structured JSON log data, builds reusable detection queries, and identifies indicators of compromise (IOCs) such as DGA/beaconing behavior, phishing domains, SQL injection, XSS, malicious tooling, and possible data exfiltration.

---

## 🎯 Objectives

- Ingest and validate multiple log sources (DNS + HTTP) into Splunk
- Build SPL detection queries aligned with real SOC use cases
- Detect DNS-based threats: DGA behavior, NXDOMAIN spikes, suspicious TLDs, beaconing
- Detect HTTP-based threats: SQL injection, XSS, malicious user-agents, scanning, exfiltration
- Correlate findings **across log sources** to validate whether a host shows signs of compromise across both DNS and HTTP layers
- Practice SOC triage and threat-hunting methodology end-to-end

---

## 🧰 Tools & Technologies

- Splunk Enterprise (Search & Reporting App)
- SPL (Search Processing Language)
- JSON-formatted DNS and HTTP log datasets
- SOC threat-hunting & detection engineering methodology

---

## 📂 Dataset Details

| Log Source | Index | Format | Key Fields |
|---|---|---|---|
| DNS Logs | `main` | JSON | timestamp, src_ip, dst_ip, fqdn, query_type, response_code, bytes |
| HTTP Logs | `http_lab` | JSON | timestamp, src_ip, dest_ip, method, uri, status, bytes, user_agent |

Both datasets contain a mix of normal and simulated malicious activity for realistic detection practice.

---

## ⚙️ Data Ingestion Steps

1. Open Splunk → **Settings** → **Add Data** → **Upload**
2. Upload the DNS JSON log file → set sourcetype = `_json` → index into `main`
3. Upload the HTTP JSON log file → set sourcetype = `_json` → index into `http_lab`
4. Set the timestamp field for each source
5. Verify field extraction in the Events view for both indexes

---

## 🧩 Part 1: DNS Threat Analysis

### 1️⃣ Top Queried Domains
Identifies the most frequently requested domains to establish a traffic baseline and flag unusually high-frequency lookups that may indicate beaconing.

```spl
index=main sourcetype=_json
| stats count by fqdn
| sort -count
```

### 2️⃣ High DNS Activity Hosts
Flags source IPs generating excessive DNS requests — a common starting point for identifying compromised or misconfigured hosts.

```spl
index=main sourcetype=_json
| stats count by src_ip
| sort -count
```

### 3️⃣ NXDOMAIN Detection (DGA Indicator)
Filters failed DNS resolutions per host. High NXDOMAIN volume can indicate DGA-based malware or failed C2 callback attempts.

```spl
index=main sourcetype=_json response_code=NXDOMAIN
| stats count by src_ip
| sort -count
```

### 4️⃣ Suspicious Domain Hunt
Hunts for domains using high-risk or uncommon TLDs frequently tied to phishing/malware infrastructure.

```spl
index=main sourcetype=_json
| where like(fqdn,"%.xyz") OR like(fqdn,"%.ru") OR like(fqdn,"%.top") OR like(fqdn,"%.fake")
| stats count by fqdn, src_ip
| sort -count
```

### 5️⃣ DNS Traffic Trend
Visualizes DNS query volume over 5-minute intervals to surface spikes, beaconing patterns, or unusual activity windows.

```spl
index=main sourcetype=_json
| timechart span=5m count
```

---

## 🧩 Part 2: HTTP Threat Analysis

### 1️⃣ Top Source IPs — High Traffic / Scanning Hosts
Surfaces IPs generating the most HTTP requests — useful for spotting scanners, bots, or abusive hosts.

```spl
index=http_lab sourcetype=_json
| stats count by src_ip
| sort -count
```

### 2️⃣ SQL Injection Attempt Detection
Searches for common SQLi keywords and payload patterns within URL parameters.

```spl
index=http_lab sourcetype=_json
| search uri="*OR 1=1*" OR uri="*UNION*" OR uri="*SELECT*"
| table _time src_ip method uri status user_agent
```

### 3️⃣ XSS Attempt Detection
Finds cross-site scripting attempts where attackers inject JavaScript via URL parameters.

```spl
index=http_lab sourcetype=_json
| search uri="*<script>*" OR uri="*alert*"
| table _time src_ip uri status
```

### 4️⃣ Malicious Tool User-Agent Detection
Identifies requests from known attack/automation tools via the User-Agent field.

```spl
index=http_lab sourcetype=_json
| search user_agent="*sqlmap*" OR user_agent="*nikto*" OR user_agent="*curl*" OR user_agent="*python*"
| stats count by src_ip user_agent
```

### 5️⃣ High Error Code Activity — Scanning / Abuse Indicator
Flags IPs generating many 4xx/5xx responses, often a sign of brute force or directory scanning.

```spl
index=http_lab sourcetype=_json status>=400
| stats count by src_ip status
| sort -count
```

### 6️⃣ Large Data Transfer — Possible Exfiltration
Calculates total bytes transferred per source IP to detect abnormal downloads/uploads.

```spl
index=http_lab sourcetype=_json
| stats sum(bytes) as total_bytes by src_ip
| sort -total_bytes
```

---

## 🔗 Part 3: Cross-Log Correlation (What Ties This Project Together)

Individually, DNS and HTTP analysis each tell half a story. A real SOC investigation asks: **"Does this host show suspicious behavior across multiple layers?"** This section correlates findings from both indexes to validate whether a source IP flagged in DNS analysis also appears in HTTP-based attack activity.

### 7️⃣ Hosts Appearing in Both DNS and HTTP Threat Activity
Identifies source IPs common to both log sources — a strong signal of an active, multi-stage compromise rather than an isolated anomaly.

```spl
index=main sourcetype=_json response_code=NXDOMAIN
| stats count as dns_nxdomain_count by src_ip
| join src_ip
    [ search index=http_lab sourcetype=_json status>=400
      | stats count as http_error_count by src_ip ]
| table src_ip dns_nxdomain_count http_error_count
| sort -dns_nxdomain_count
```

**Why this matters:** A host generating both high NXDOMAIN failures (possible DGA/malware beaconing) *and* high HTTP error rates (possible scanning or exploitation attempts) is a much higher-confidence indicator of compromise than either signal alone — this is the core logic behind real SIEM correlation rules and detection engineering.

---

## ✅ Conclusion

This project demonstrates practical, cross-source SOC analyst capabilities using Splunk. By ingesting and analyzing both DNS and HTTP log data, it identifies key threat indicators — DGA/beaconing behavior, phishing domains, SQL injection, XSS, malicious tooling, scanning activity, and potential data exfiltration — and then **correlates them across log sources** to simulate genuine incident triage rather than isolated log review.

The result is a reusable SPL detection query library covering **11+ detection use cases**, reflecting hands-on experience with SIEM-based monitoring, multi-source log correlation, and threat hunting methodology directly relevant to SOC Analyst and Detection Engineer roles.

---

## 🛠️ Skills Demonstrated

`Splunk Enterprise` `SPL Query Development` `SIEM Monitoring` `DNS Threat Analysis` `HTTP/Web Attack Detection` `Log Correlation` `Threat Hunting` `IOC Identification` `SOC Triage Methodology`
