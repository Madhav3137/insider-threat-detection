# CERT Insider Threat Dataset (Release 4.2) Overview

The **CERT Insider Threat Test Dataset** is a synthetic, high-fidelity benchmark dataset developed by Carnegie Mellon University's Software Engineering Institute (SEI) to facilitate research into insider threat detection.

## Dataset Structure
Release 4.2 models an organization of 1,000 employees over an extended timeframe, with both benign daily workflows and injected malicious insider scenarios.

### Core Telemetry Streams
1. **`logon.csv`**:
   - Fields: `id`, `date`, `user`, `pc`, `activity` (Logon, Logoff).
   - Cyber Significance: Identifies odd hours, concurrent sessions, or unauthorized workstation logins.
2. **`device.csv`**:
   - Fields: `id`, `date`, `user`, `pc`, `activity` (Connect, Disconnect).
   - Cyber Significance: Tracks USB/removable media insertion, a primary vector for data exfiltration.
3. **`http.csv`**:
   - Fields: `id`, `date`, `user`, `pc`, `url`, `content`.
   - Cyber Significance: Exposes visits to job hunting sites, unauthorized cloud storage (e.g. Dropbox, Google Drive), and suspicious domains.
4. **`email.csv`**:
   - Fields: `id`, `date`, `user`, `pc`, `to`, `cc`, `bcc`, `from`, `size`, `attachments`, `content`.
   - Cyber Significance: Measures data exfiltration to personal email accounts or competitor domains.
5. **`file.csv`**:
   - Fields: `id`, `date`, `user`, `pc`, `filename`, `content`.
   - Cyber Significance: Captures bulk downloads, file copies to external media, or access to sensitive intellectual property.

## Injected Threat Scenarios in r4.2
- **Scenario 1**: Employee starts surfing job hunting sites, downloads unauthorized files after hours, copies them to a USB thumb drive, and resigns shortly after.
- **Scenario 2**: Employee steals confidential customer data by emailing compressed attachments to a personal external email.
- **Scenario 3**: System administrator misuses privileges to log in to unauthorized machines and install malware or access private directories.
