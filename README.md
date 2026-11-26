# PacketPulse SOC

[![Local-First](https://img.shields.io/badge/Privacy-100%25%20Local--First-4ade80?style=flat-square)](#privacy)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-38bdf8?style=flat-square)](#how-to-run-locally-windows)
[![Stack](https://img.shields.io/badge/Built%20With-HTML%20%7C%20CSS%20%7C%20JS-f2f2f2?style=flat-square)](#how-it-works)
[![License: MIT](https://img.shields.io/badge/License-MIT-fbbf24?style=flat-square)](LICENSE)
[![Repo](https://img.shields.io/github/last-commit/ragib-nadim/packetpulse-soc?style=flat-square&color=a78bfa)](https://github.com/ragib-nadim/packetpulse-soc)

A beginner-friendly, browser-based network traffic triage workbench for cybersecurity students and SOC analysts. Upload a Wireshark CSV export and receive an easy-to-understand report highlighting unusual traffic patterns worth investigating.

## Project Purpose

This is an **educational** project. It helps people understand how a SOC analyst or network defender might identify unusual traffic patterns in network captures. The tool does **not** claim that unusual traffic automatically means malicious activity — it identifies activity worth investigating and explains why.

## How It Works

1. Capture network traffic using Wireshark (on a network you own or are authorised to monitor).
2. Export the packet list as CSV from Wireshark.
3. Upload the CSV into PacketPulse SOC.
4. The tool parses the CSV locally in your browser and analyses the traffic.
5. You receive a clear report with summary cards, protocol distribution, top hosts, and explainable alerts.

## Privacy

**All analysis happens locally inside your browser.** The uploaded Wireshark CSV is never uploaded to a server, never sent to an AI provider, never sent to an analytics platform, never stored remotely, and never transmitted to any external API. There are no analytics, tracking, cookies, advertisements, or telemetry.

A privacy banner in the application states: "Your packet capture data is analysed locally in your browser and is not uploaded anywhere."

## How to Run Locally (Windows)

No installation required. No Node.js, no Python, no build step.

1. Download or clone this repository:
   ```bash
   git clone https://github.com/ragib-nadim/packetpulse-soc.git
   ```
2. Open the folder `packetpulse-soc`.
3. Double-click `index.html` to open it in your web browser (Chrome, Edge, Firefox, or Brave).
4. Upload a Wireshark CSV, or click one of the "Load Sample" buttons to try with sample data.

To host on GitHub Pages, push the files to `https://github.com/ragib-nadim/packetpulse-soc`, open **Settings → Pages**, and deploy from the `main` branch (`/root`).

## How to Export Wireshark Packets as CSV

1. Open Wireshark.
2. Capture traffic in an authorised environment.
3. Stop the capture.
4. Go to **File** → **Export Packet Dissections** → **As CSV**.
5. Select "Packet list lines" and save the file.
6. Upload the CSV into this tool.

> **Authorisation:** Only capture traffic from systems and networks you own or are authorised to monitor.

## Supported CSV Fields

The tool tolerates reasonable variations in column naming. Recognised field aliases include:

| Logical Field | Accepted Column Names |
|---------------|----------------------|
| Source | Source, Source IP, src, ip.src, Source Address, IP Source |
| Destination | Destination, Destination IP, dst, ip.dst, Destination Address, IP Destination |
| Protocol | Protocol |
| Length | Length, Frame Length, frame.len, Size |
| Info | Info |

If required fields are missing, the tool will not crash. It shows a clear message such as: "This CSV does not appear to contain a Source address column."

## Detection Rules

The tool uses an **explainable rule-based detection engine** (no machine learning). Each rule shows: rule name, severity, evidence, why the activity could matter, possible benign explanations, and suggested investigation.

### Rule 1 — High Packet Volume
- **Default threshold:** More than 50 packets from one source host (configurable).
- **Severity:** Medium
- **What it flags:** A source host generating significantly more traffic than expected.
- **Why it matters:** Unusual volume may warrant investigation.
- **Possible benign explanations:** Legitimate file transfer, software updates, backups, automated scripts, misconfiguration.

### Rule 2 — Possible Network Scanning
- **Default threshold:** More than 10 unique destinations from one source (configurable).
- **Severity:** Medium
- **What it flags:** One source communicating with many unique destination IP addresses.
- **Why it matters:** May indicate network discovery or scanning behaviour.
- **Possible benign explanations:** Network management software, vulnerability scanner, asset discovery system, monitoring software.

### Rule 3 — Possible Port Scanning
- **Default threshold:** More than 10 unique destination ports (configurable).
- **Severity:** Medium
- **What it flags:** One source contacting many different ports on the same destination.
- **Note:** Only active if the CSV Info field provides enough port information.
- **Why it matters:** May indicate port scanning.
- **Possible benign explanations:** Legitimate service discovery, application behaviour, software updates, monitoring tools.

### Rule 4 — High ICMP Activity
- **Default threshold:** More than 30 ICMP packets from one source (configurable).
- **Severity:** Low
- **What it flags:** Unusually high ICMP traffic from a single host.
- **Why it matters:** May indicate network discovery or troubleshooting.
- **Possible benign explanations:** Troubleshooting, monitoring, ping sweeps, network discovery.

### Rule 5 — High DNS Query Activity
- **Default threshold:** More than 30 DNS packets from one source (configurable).
- **Severity:** Low
- **What it flags:** Unusually high DNS activity from a single source.
- **Why it matters:** May indicate automated lookups or suspicious beaconing.
- **Possible benign explanations:** Normal browsing, software updates, automated applications, misconfigured systems.

### Rule 6 — Repeated Source-to-Destination Communication
- **Default threshold:** More than 40 packets from one source to the same destination (configurable).
- **Severity:** Informational
- **What it flags:** Repeated communication between the same source and destination.
- **Why it matters:** May represent normal application traffic or unusual automated activity.
- **Possible benign explanations:** Normal application traffic, database replication, backup traffic, streaming.

## Investigation Score

Instead of a fake "malicious percentage" score, the tool provides an explainable investigation score:

- +20 High packet volume
- +15 Large number of destinations
- +15 High ICMP activity
- +15 High DNS activity
- +15 Possible port scanning
- +10 Repeated source-to-destination communication

The score is labelled (e.g., "Elevated Activity") and the user can see exactly what contributed to it. This does **not** imply mathematical certainty.

## Configurable Thresholds

All detection thresholds are configurable in the Settings section. A Reset Defaults button restores the educational defaults.

> **Important:** Thresholds should be adjusted based on the environment. A busy server may legitimately generate thousands of packets, while the same activity from another endpoint might deserve investigation. These numbers are educational defaults, not universal security thresholds.

## Sample Data

Three safe fictional sample CSV files are included in the `samples/` folder:

- `samples/normal-traffic.csv` — Ordinary-looking traffic between fictional/private hosts.
- `samples/high-volume-traffic.csv` — One source generating more than 50 packets (triggers Rule 1).
- `samples/mixed-soc-lab.csv` — Normal traffic + high-volume source + ICMP activity + host scanning + repeated source-to-destination traffic.

Use the sample buttons in the application to test without uploading a file. Sample data is clearly labelled "Demo Data".

## Limitations

- CSV does not contain all information available in a PCAP (no raw payloads, no reliable TCP flags in many exports).
- Encrypted traffic (HTTPS/TLS) limits visibility into what is actually being sent.
- Packet volume alone does not indicate malicious activity.
- Thresholds vary greatly by environment.
- NAT can affect host attribution (many devices may appear as one IP).
- Protocol labels depend on Wireshark's interpretation.
- The tool does not perform malware analysis.
- The tool does not replace Wireshark, IDS, SIEM, or professional network monitoring.
- Rule 7 (TCP SYN heavy activity) is not implemented in Version 1 because CSV Info fields do not reliably expose TCP flags across all Wireshark exports.

## False Positives

Alerts indicate activity worth investigating. They do **not** prove malicious behaviour. An anomaly is a starting point for investigation, not proof of compromise. Always correlate with other security telemetry before drawing conclusions.

## Security

- Files are validated by type (only `.csv` accepted).
- Malformed CSV is handled safely without crashing.
- All CSV content is HTML-escaped before being inserted into the page, preventing DOM-based injection.
- Uploaded information is never sent externally.
- Nothing contained in a CSV is executed.

## Accessibility

- Semantic HTML throughout.
- Keyboard-accessible controls (drag zone is keyboard-operable via Enter/Space).
- Visible focus indicators.
- Readable typography with good colour contrast.
- Useful labels and ARIA attributes where appropriate.

## How to Think Like an Analyst

1. Observe unusual behaviour.
2. Identify the source and destination.
3. Determine which protocol is involved.
4. Establish whether the activity is expected.
5. Look for supporting indicators.
6. Correlate with other security telemetry.
7. Decide whether further investigation is required.

**Key lesson:** An anomaly is a starting point for investigation, not proof of compromise.

## Disclaimer

**Educational network triage tool.** Alerts indicate activity worth investigating and do not prove malicious behaviour.

**Only analyse traffic from systems and networks you own or are authorised to monitor.**

This tool does not replace Wireshark, IDS, SIEM, or professional network monitoring. It does not perform malware analysis.

## Future Improvements (Not in Version 1)

- Direct .pcap support
- Direct .pcapng support
- TCP flag analysis
- Time-window based detections
- Traffic baselining
- Network graphs
- GeoIP
- Threat intelligence enrichment
- DNS-domain analysis
- Exportable SOC report
- IDS-style detection rules

No external APIs are used in Version 1, and none are planned without explicit user consent.

## License

MIT License — see [LICENSE](LICENSE) for details.
