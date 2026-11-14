# Suspicious Email & Outbound Communication Playbook
**Document Source:** SentinelAI Project Knowledge Base  
**Category:** EMAIL_SECURITY  
**Version:** 1.0  
**Classification:** TLP:AMBER (Internal Defensive Reference)

## Purpose
This playbook outlines procedures for investigating anomalous outbound email activity, unexpected external recipients, high attachment counts, and large file transmission over enterprise messaging channels.

## Observed Indicators
- Significant surge in total emails sent (`emails_sent`) relative to the employee's historical baseline.
- High proportion of outbound messages addressed to external domains (`external_email_count`).
- Unusual volume or size of email attachments (`total_attachment_count`, `large_email_count`).
- Elevated messaging operations during late-night or non-business hours (`after_hours_email_count`).

## Investigation Steps
1. **Recipient Domain Analysis:**
   - Review destination email addresses and recipient domains (e.g., personal webmail like Gmail/Yahoo vs. authorized clients).
   - Check if external recipients match known corporate contractors, vendors, or partner organizations.
2. **Attachment & Content Inspection:**
   - Examine attachment filenames, extensions (`.zip`, `.csv`, `.sql`, `.pdf`), and aggregate byte sizes.
   - Cross-reference attachment filenames with corporate codebases, client databases, or financial reports.
3. **Mailbox Rule & Forwarding Verification:**
   - Inspect email server logs for newly created inbox rules (e.g., auto-forwarding, hide-in-folder rules).
   - Check for automated mass-forwarding rules directing corporate traffic to personal accounts.
4. **Sender Account Telemetry:**
   - Check mail gateway authentication logs for anomalous client user-agents or geolocation shifts.
   - Verify whether outbound messages originated from the corporate web client, Outlook desktop, or third-party SMTP.

## Evidence That Should Be Collected
- Secure Email Gateway (SEG) message audit trails and transmission receipts.
- Mailbox configuration dump including inbox forwarding and delegate access rules.
- Email header traces including originating IP, Message-ID, and client submission protocol.
- Content inspection hashes or DLP classification tags for attached files.

## False Positive Considerations
- Sales and recruitment representatives regularly contact numerous external domains with company collateral.
- Quarterly newsletter distribution or marketing blasts may generate temporary outbound spikes.
- Routine vendor communications involving contract negotiations or project handoffs.

## Escalation Criteria
- Confidential files or proprietary source code transmitted to free personal webmail addresses.
- Detection of auto-forwarding rules forwarding incoming executive or sensitive communications externally.
- Outbound emails originating from IP addresses inconsistent with corporate VPN or office subnets.
