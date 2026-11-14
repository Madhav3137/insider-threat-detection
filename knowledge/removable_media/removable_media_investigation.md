# Removable Media & USB Exfiltration Playbook
**Document Source:** SentinelAI Project Knowledge Base  
**Category:** REMOVABLE_MEDIA  
**Version:** 1.0  
**Classification:** TLP:AMBER (Internal Defensive Reference)

## Purpose
This playbook defines standardized investigative procedures for assessing suspicious removable storage activity. Physical USB mass-storage devices represent one of the primary vectors for unauthorized enterprise data staging and exfiltration.

## Observed Indicators
- Statistically anomalous USB connection counts (`usb_connect_count`, `usb_disconnect_count`).
- Connections of multiple distinct removable media serial numbers (`unique_devices`).
- Unusually high volume of file copy operations (`files_copied`, `unique_files`).
- Rapid sequence of USB insert, mass file copy, and immediate device ejection during non-standard hours.

## Investigation Steps
1. **Device Identification:**
   - Extract device hardware vendor, product identifier (VID/PID), and serial number from USB telemetry.
   - Verify whether the attached USB drive is an authorized corporate encrypted storage asset.
2. **File Transfer Scope Analysis:**
   - Determine the specific paths, file extensions, and estimated volumes copied to external media.
   - Inspect Data Loss Prevention (DLP) telemetry for sensitive data classifications (e.g., PII, source code, IP).
3. **Temporal Context:**
   - Compare device connection timestamps against employee shift schedules and off-hours authorizations.
   - Assess whether the USB insertion immediately followed mass downloads from internal repositories.
4. **Endpoint File System Audit:**
   - Examine local staging folders (e.g., `C:\Users\<user>\AppData\Local\Temp`, zip archives, `.tar.gz`).
   - Look for archival or compression tools executed prior to removable storage insertion.

## Evidence That Should Be Collected
- Operating system USB connection artifacts (Windows Registry `USBSTOR`, `MountedDevices`, setupapi.dev.log).
- DLP endpoint agent logs including file copy transaction records and hash values.
- Workstation shell execution and archive command logs.
- Corporate encrypted media asset registry records.

## False Positive Considerations
- IT support personnel frequently use external drives for system imaging, offline driver installations, or workstation re-provisioning.
- Marketing, media, or engineering personnel may transfer authorized promotional materials or large test datasets.
- Certain virtual peripherals, smart card readers, or docking stations register as USB device insertions.

## Escalation Criteria
- Unencrypted, non-corporate USB device attachment combined with mass transfer of confidential file types.
- USB activity immediately preceding announced employee resignation or performance PIP status.
- Concurrently observed file deletion or anti-forensic cleaning commands on local storage.
