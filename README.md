# 🔎 Azure RDP Brute Force Investigation

**Threat Type:** Brute Force Authentication Attempt  
**Environment:** Microsoft Azure  
**Detection Method:** Microsoft Defender Advanced Hunting (KQL)


## Platforms and Languages Leveraged
- Windows 10 Virtual Machines (Microsoft Azure)
- EDR Platform: Microsoft Defender for Endpoint
- Kusto Query Language (KQL)

---
# 🧠 Investigation Overview

During routine security maintenance, the security team was tasked with identifying virtual machines within the **Shared Services cluster** (DNS, Domain Services, DHCP, etc.) that may have been unintentionally exposed to the public internet.

An Azure virtual machine named **xj11** was discovered to be **internet-facing due to a misconfigured Network Security Group (NSG) rule**.

Because externally exposed systems are common targets for automated credential attacks, an investigation was conducted to determine:

- Whether external actors attempted authentication
- Whether any brute-force attempts were successful
- Whether unauthorized access to the system occurred

---
# ⚠️ Initial Finding: Public Exposure

Device Name "xj11" had been internet facing for several days.

**Last confirmed internet-facing timestamp** Feb 25, 2026 1:35:18 AM UTC 

```kql
DeviceInfo
| where DeviceName == "xj11"
| where IsInternetFacing == true
| order by Timestamp desc
```
----
# 🚨 Suspicious Activity Identified

Authentication logs revealed multiple external IP addresses attempting to authenticate to the system.

These attempts generated repeated failed login events, a common indicator of automated brute-force activity targeting exposed remote services such as RDP.

<img width="642" height="195" alt="image" src="https://github.com/user-attachments/assets/662a9b16-52f6-4148-b210-8d27410ec601" />


```kql
DeviceLogonEvents
| where DeviceName == "xj11"
| where LogonType has_any("Network", "Interactive", "RemoteInteractive", "Unlock")
| where ActionType == "LogonFailed"
| where isnotempty(RemoteIP)
| summarize Attempts = count() by ActionType, RemoteIP, DeviceName
| order by Attempts
```
# 🔍 Validation: Were Any Logins Successful?

To validate whether the suspected brute-force sources achieved authentication, I filtered DeviceLogonEvents for successful network logons where the RemoteIP matched the set of identified attacker IPs. No matching events were found, supporting the conclusion that no unauthorized access occurred from these sources.

```kql
let RemoteIPsInQuestion = dynamic(["111.240.103.12","38.225.206.208", "1.55.108.78", "2.57.121.20", "34.140.188.44"]);
DeviceLogonEvents
| where LogonType == "Network"
| where ActionType == "LogonSuccess"
| where RemoteIP has_any(RemoteIPsInQuestion)

< Query No Results >
```
----
# 📊 Review of Legitimate Login Activity
Review of the last 30 days of authentication logs identified nine (9) successful remote/network logons, all attributed to the assigned user of the system. No successful logons from unauthorized accounts were observed. The source IP addresses and login timestamps were also consistent with the user’s known work schedule and typical network location, indicating no evidence of brute-force activity or unauthorized access.+



```kql 
DeviceLogonEvents
| where DeviceName == "xj11"
| where LogonType == "Network"
| where ActionType == "LogonFailed"
| where AccountName == "xj11"
| summarize count()
```
----
# 🌍 Source IP Validation
All successful login events for the xj11 account were reviewed to determine whether any originated from unusual or unexpected IP addresses. Each login was confirmed to be from a known and expected source, with no anomalous locations identified.

```kql
DeviceLogonEvents
| where DeviceName == "xj11"
| where LogonType == "Network"
| where ActionType == "LogonSuccess"
| where AccountName == "xj11"
| summarize LoginCount = count()by DeviceName, ActionType, AccountName, RemoteIP
```
<img width="781" height="133" alt="image" src="https://github.com/user-attachments/assets/ab98949f-67e2-4f2c-9aae-a7584baa3851" />

---
# 🧾 Investigation Outcome

The investigation confirmed that the virtual machine xj11 had been unintentionally exposed to the public internet, allowing external actors to attempt authentication against the system.

However, further analysis determined that:

- None of the suspicious IP addresses successfully authenticated

- All successful logons were associated with the legitimate user account

- Login timestamps and source IP addresses matched expected user activity

Based on the available evidence, no unauthorized access or system compromise occurred.
-----

# 🔐 Remediation Actions
The misconfigured Network Security Group (NSG) rule was corrected to eliminate public exposure.

The hardened configuration now:

- Allows RDP access only from trusted IP addresses

- Blocks all inbound connections from the public internet

- This prevents external actors from attempting authentication against the system.
-----
## 🧩 MITRE ATT&CK Mapping

The activity observed during the investigation aligns with techniques in the MITRE ATT&CK framework related to unauthorized authentication attempts against externally exposed services.

| MITRE Tactic | MITRE Technique | Technique ID | Relevance to Investigation |
|--------------|-----------------|--------------|-----------------------------|
| Initial Access | External Remote Services | T1133 | The virtual machine was exposed to the public internet allowing remote authentication attempts. |
| Credential Access | Brute Force: Password Guessing | T1110.001 | Multiple external IP addresses generated repeated failed authentication attempts against the system. |
#
