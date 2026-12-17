# SOC/XDR Home Lab Project Report
## Attack Simulation, Detection Engineering, and Incident Response with Wazuh

**Author:** Kaveesha Anushan  
**Date:** December 15, 2026  
**Platform:** Wazuh v4.14.11 | VirtualBox | Ubuntu | Windows 11 | Kali Linux

---

## 1. Executive Summary

This project demonstrates the deployment, configuration, tuning, and validation of an open-source Security Operations Center (SOC) and Extended Detection and Response (XDR) home lab using **Wazuh v4.14.11**. The lab operated within an isolated VirtualBox host-only environment. Attack simulations launched from a Kali Linux workstation against a monitored Windows 11 endpoint (`windows-victim`, hostname `DEKSTOP-Kaveesha`) were collected, analyzed, and correlated into security alerts.

### Key outcomes

- **Endpoint telemetry and File Integrity Monitoring (FIM):** Validated real-time monitoring of `C:\SensitiveData`. File modification generated Wazuh Rule `550` (Level 7).
- **Brute-force simulation and custom detection engineering:** Simulated repeated SMB authentication failures. Windows Security Event ID `4625` generated Wazuh Rule `60122` (Level 5). A custom correlation rule, `100101`, was created and validated to detect repeated failures within a 60-second window, raising a Level 12 alert and mapping the activity to MITRE ATT&CK technique `T1110`.
- **Configuration auditing and service reliability:** Evaluated endpoint configuration using Security Configuration Assessment (SCA) against the CIS Microsoft Windows 11 Enterprise Benchmark v3.0.0. Troubleshooting also addressed Wazuh Manager startup timeouts and local API authentication lockouts (`127.0.0.1:55000`).

---

## 2. Lab Architecture and Infrastructure

The environment used an isolated host-only network (`192.168.56.0/24`) to contain simulated reconnaissance and authentication testing.

| Component | Hostname / Identifier | IP address | OS / Platform | Role |
|---|---|---|---|---|
| SIEM / XDR Manager | `wazuh-server` | `192.168.56.101` | Ubuntu Linux | Wazuh Manager v4.14.11, Indexer, and Dashboard |
| Monitored endpoint | `windows-victim` (`DEKSTOP-Kaveesha`) | `192.168.56.1` | Windows 11 | Target endpoint running Wazuh Agent (`id: 001`) |
| Attack machine | `KALI` | `192.168.56.0/24` network | Kali Linux | Network reconnaissance with Nmap and SMB authentication testing with `smbclient` |

### 2.1 Telemetry pipeline

1. **Windows EventChannel:** Forwards Windows Security Audit events, including Event ID `4625` logon failures, from the monitored endpoint to the Wazuh Manager.
2. **Syscheck / FIM:** Monitors `C:\SensitiveData` for file creation, modification, and checksum changes.
3. **Security Configuration Assessment (SCA):** Evaluates Windows 11 security settings against the CIS Microsoft Windows 11 Enterprise Benchmark v3.0.0.

---

## 3. Attack Simulation and Detection Engineering

### 3.1 Network reconnaissance

A TCP SYN service scan was run from Kali Linux:

```bash
sudo nmap -sS -sV -T4 192.168.56.1
```

The scan identified the following open ports on `windows-victim`:

| Port | Service identified |
|---|---|
| `135/tcp` | MSRPC |
| `139/tcp` | NetBIOS-SSN |
| `445/tcp` | Microsoft-DS / SMB |
| `902/tcp` | VMware authentication service |
| `912/tcp` | VMware authentication service |
| `3306/tcp` | MySQL |

RDP (`3389/tcp`) was closed, so SMB (`445/tcp`) was selected for the controlled authentication-failure simulation.

### 3.2 File Integrity Monitoring validation

A file inside the monitored `C:\SensitiveData` directory was modified on the Windows endpoint. Wazuh generated **Rule `550`** (`Integrity checksum changed.`, Level 7).

This confirmed that the FIM configuration could detect changes to files within the monitored directory and report them to the Wazuh Dashboard.

### 3.3 SMB authentication attack simulation

Initial testing with Hydra against SMBv2/SMBv3 returned protocol negotiation errors (`invalid reply from target`). The test was then performed with `smbclient`, which successfully generated NTLM network logon failures.

The following loop generated six failed authentication attempts:

```bash
for i in 1 2 3 4 5 6; do
  smbclient //192.168.56.1/IPC$ -U 'labtestuser%WrongPass123!' >/dev/null 2>&1
done
```

#### Baseline telemetry analysis

Each failed attempt generated Windows Security Event ID `4625`. The recorded event details included:

- **Logon Type:** `3` (network logon)
- **Status:** `0xc000006d`
- **Sub Status:** `0xc0000064`
- **Wazuh rule:** `60122`
- **Rule description:** `Logon Failure - Unknown user or bad password`
- **Severity:** Level 5

The event data also recorded `workstationName: KALI` and `targetUserName: labtestuser`. The reported `ipAddress` was `192.168.56.1`; this should be interpreted in the context of the lab's network and event-field reporting rather than assumed to identify the actual Kali source address.

### 3.4 Custom correlation rule engineering

Individual Level 5 alerts can be difficult to distinguish from routine authentication noise. A custom Wazuh rule was therefore added to `/var/ossec/etc/rules/local_rules.xml` to correlate repeated events matching Rule `60122`.

```xml
<group name="local,windows,authentication_failed,">
  <rule id="100101" level="12" frequency="5" timeframe="60">
    <if_matched_sid>60122</if_matched_sid>
    <description>Brute-force alert: Multiple Windows failed logon attempts (Rule 60122) detected within 60 seconds.</description>
    <mitre>
      <id>T1110</id>
    </mitre>
    <group>authentication_failures,brute_force,</group>
  </rule>
</group>
```

#### Validation

- The ruleset syntax was checked using `/var/ossec/bin/wazuh-logtest`.
- The six-attempt `smbclient` test was repeated.
- Wazuh generated the individual `60122` alerts and the custom **Rule `100101`** alert after the configured frequency threshold was met.
- The custom alert was Level 12 and mapped to MITRE ATT&CK `T1110` (Brute Force).

This demonstrated a basic detection-engineering workflow: generate controlled activity, inspect the resulting telemetry, create a correlation rule, validate the rule, and confirm the alert in the dashboard.

---

## 4. Detection Summary

| Activity | Tool / action | Windows / OS event | Wazuh rule | Severity | MITRE ATT&CK |
|---|---|---|---|---|---|
| Sensitive file modification | Edit a file in `C:\SensitiveData` | Syscheck checksum change | `550` | Level 7 | Not specified |
| Single failed SMB logon | `smbclient` request to `IPC$` | Security Event `4625` | `60122` | Level 5 | `T1531` shown in the base-rule context; verify mapping before external use |
| SMB authentication burst | Six `smbclient` attempts within 60 seconds | Five or more correlated `60122` events | `100101` (custom) | Level 12 | `T1110` |
| Baseline policy audit | Automated SCA scan | CIS Windows 11 Benchmark v3.0.0 checks | `19005` / `19009` | Levels 3–9 | Configuration assessment |

---

## 5. Engineering Challenges and Troubleshooting

### 5.1 Wazuh Manager service timeout and API authentication lockout

**Symptom:** The dashboard displayed `[API connection] No API available to connect`. Inspection using `systemctl status wazuh-manager` and `/var/ossec/logs/api.log` indicated that `wazuh-manager.service` had timed out during startup. Related processes, including `wazuh_apid.py`, `wazuh-authd`, and `wazuh-db`, remained running. Repeated authentication attempts by `wazuh-wui` were associated with a `403` response from the local API at `127.0.0.1`.

**Resolution performed:** The lingering processes were stopped using `wazuh-control stop` and `pkill -f "/var/ossec/"`. The Wazuh Manager was then restarted, followed by the Wazuh Dashboard.

> Operational caution: `pkill -f "/var/ossec/"` is broad and can terminate multiple Wazuh processes. In a production environment, prefer documented service-management commands and verify process state before terminating processes manually.

### 5.2 Dashboard alert-noise filtering

**Symptom:** Routine Windows Installer events (Rule `60635`) and rootcheck events (Rule `510`) made it harder to isolate the high-priority attack telemetry in the Threat Hunting view.

**Resolution:** A targeted DQL query was used to focus on the relevant endpoint and authentication rules:

```text
agent.name: windows-victim AND (rule.id: 100101 OR rule.id: 60122)
```

This made the authentication-failure events easier to review during triage and reporting.

---

## 6. Remediation and Future Enhancements

### 6.1 Endpoint hardening through SCA remediation

Review the CIS Windows 11 Enterprise Benchmark findings and remediate applicable configuration gaps. Examples identified during the assessment included password-history and maximum-password-age settings under Rule `19009`.

Where appropriate, review and configure the relevant policies through Local Security Policy (`secpol.msc`). Re-run the SCA assessment afterward to measure whether the compliance score improves. Any target score should be based on the actual benchmark results and the organization's security requirements.

### 6.2 Safe Active Response automation

Develop a host-safe Wazuh Active Response workflow triggered by custom Rule `100101`. A suitable first implementation would log the incident or generate a notification containing relevant event details, such as the workstation name and target account.

Avoid automatically blocking `192.168.56.1` until the source-address attribution and network topology are confirmed. In this lab, that address is also associated with the Windows endpoint / host-only network context, so blocking it could disrupt the lab rather than isolate the attacker.

### 6.3 Expanded detection coverage

Potential next steps include:

- Enable and collect PowerShell Script Block Logging (Event ID `4104`).
- Create and test custom detections for suspicious PowerShell activity.
- Add more focused FIM monitoring for sensitive directories and high-value files.
- Improve alert context by validating source IP, workstation name, target account, and logon type.
- Document incident triage steps, containment decisions, recovery, and lessons learned.

---

## 7. Conclusion

This home lab provided practical experience with core SOC workflows using Wazuh. It covered endpoint onboarding and telemetry collection, file-integrity monitoring, network reconnaissance, controlled SMB authentication testing, Windows event analysis, custom rule development, alert triage, SCA assessment, and troubleshooting.

The most significant detection-engineering result was the creation and validation of custom Rule `100101`, which correlated repeated Windows logon failures into a higher-severity alert mapped to MITRE ATT&CK `T1110`.

The project establishes a foundation for further Blue Team development, particularly in detection tuning, Windows event analysis, endpoint hardening, and safe incident-response automation.

---

## Appendix A. Key Commands and Paths

| Purpose | Command / path |
|---|---|
| Nmap SYN and service scan | `sudo nmap -sS -sV -T4 192.168.56.1` |
| SMB authentication-failure test | `smbclient //192.168.56.1/IPC$ -U 'labtestuser%WrongPass123!'` |
| Wazuh custom rules file | `/var/ossec/etc/rules/local_rules.xml` |
| Wazuh logtest utility | `/var/ossec/bin/wazuh-logtest` |
| Wazuh API log | `/var/ossec/logs/api.log` |
| Wazuh Manager service status | `systemctl status wazuh-manager` |
| Windows monitored directory | `C:\SensitiveData` |

## Appendix B. Evidence to Attach

For a portfolio-ready submission, add appropriately redacted screenshots of:

1. Wazuh Dashboard showing the Windows agent as active.
2. FIM alert for Rule `550`.
3. Windows Event ID `4625` / Wazuh Rule `60122` event details.
4. Custom Rule `100101` alert showing Level 12 and MITRE `T1110`.
5. SCA benchmark results and representative failed checks.
6. The custom rule in `local_rules.xml` and successful `wazuh-logtest` validation.

**Evidence note:** Screenshots should be genuine captures from the lab. Do not include passwords, API credentials, tokens, or other secrets.
