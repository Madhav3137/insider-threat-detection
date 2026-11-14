# Account Compromise & Credential Abuse Playbook
**Document Source:** SentinelAI Project Knowledge Base  
**Category:** ACCOUNT_COMPROMISE  
**Version:** 1.0  
**Classification:** TLP:AMBER (Internal Defensive Reference)

## Purpose
This playbook guides analysts in investigating indicators of compromised user credentials, impossible travel authentications, lateral movement between internal systems, and abnormal host utilization.

## Observed Indicators
- Access to an anomalous number of unique host machines (`unique_login_computers`, `unique_devices`).
- Outlier login counts (`login_count`, `after_hours_login_count`) diverging sharply from normal schedule.
- Simultaneous active interactive sessions originating from disparate physical network segments.
- Elevated failed authentication events preceding successful anomalous logins.

## Investigation Steps
1. **Authentication Timeline Reconstruction:**
   - Collate all authentication events (successful and failed) across the 24-hour evaluation window.
   - Map originating IP addresses, hostnames, and domain controllers facilitating access.
2. **Device & Host Profiling:**
   - Determine whether accessed computers are standard assigned workstations or sensitive server infrastructure.
   - Check if accessed hosts have recent vulnerability alerts or unauthorized remote management services enabled (RDP, WinRM, SSH).
3. **Session Behavior Analysis:**
   - Review process execution telemetry on target hosts following remote logon (Logon Type 3 or Type 10).
   - Look for administrative tools executed under the user context (PowerShell, `net.exe`, `whoami`, `psexec`).
4. **Credential Context:**
   - Check if the user account is listed in recent threat intelligence breach databases or credential dumps.
   - Verify whether Multi-Factor Authentication (MFA) prompts were accepted or repeatedly challenged (MFA fatigue).

## Evidence That Should Be Collected
- Active Directory / Azure AD sign-in logs with client app context and conditional access results.
- Endpoint host security logs (Event ID 4624, 4625, 4672 on Windows).
- Network perimeter firewall and VPN connection logs.
- Identity Threat Detection and Response (ITDR) telemetry.

## False Positive Considerations
- System administrators or technical leads managing batch deployments or remote patching across endpoints.
- Automated service accounts or scheduled maintenance scripts running under a named user profile.
- Dynamic network reassignment or corporate VPN pool rotation causing rapid IP shifts.

## Escalation Criteria
- Confirmation of impossible travel (logins from geographically distant regions within minutes).
- Administrative command-line tool execution on production databases or critical infrastructure under a non-admin account.
- Detection of pass-the-hash, ticket harvesting, or LSASS memory dumping attempts.
