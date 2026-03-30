# Active Directory Security Analysis

**Report ID:** AD-SEC-001  
**Category:** Active Directory Attack Detection  
**Analyst:** Michael Eziuzor  
**Date:** March 2026  

---

## 1. Overview

Active Directory (AD) is the backbone of enterprise Windows environments, 
managing authentication, authorisation, and access control across all 
users, computers, and resources. It is one of the most targeted components 
in modern cyberattacks because compromising AD means compromising the 
entire organisation.

This document covers the most common Active Directory attack techniques 
encountered in SOC environments, how they are detected, and the SIEM 
rules used to identify them.

---

## 2. Active Directory Attack Techniques

---

### 2.1 Password Spraying

**What it is:**
Password spraying is an attack where a threat actor attempts a single 
commonly used password against many accounts simultaneously. Unlike 
brute force, it avoids account lockouts by staying under the failed 
attempt threshold.

**Why attackers use it:**
It bypasses account lockout policies and is harder to detect than 
traditional brute force attacks.

**Detection Indicators:**
- Multiple Event ID 4625 (Failed Logon) across many different accounts
- All failures occurring within a short timeframe
- All failures using the same source IP
- Low failure count per account — typically 1 to 3 per account

**Key Event IDs:**

| Event ID | Description |
|----------|-------------|
| 4625 | Failed logon attempt |
| 4771 | Kerberos pre-authentication failed |

**SIEM Detection Rule (Splunk):**
index=windows EventCode=4625
| stats count by src_ip, user
| stats count as unique_users, sum(count) as total_attempts by src_ip
| where unique_users > 10 AND total_attempts < 50

---

### 2.2 Kerberoasting

**What it is:**
Kerberoasting targets service accounts in Active Directory. An attacker 
requests Kerberos service tickets for accounts with Service Principal 
Names (SPNs) and then attempts to crack the ticket offline to reveal 
the service account password.

**Why attackers use it:**
Service accounts often have weak passwords and high privileges. Cracking 
them offline generates no failed logon events, making it stealthy.

**Detection Indicators:**
- High volume of Event ID 4769 (Kerberos Service Ticket Requested)
- Requests for RC4 encryption type (type 0x17) — weaker and easier to crack
- Requests targeting multiple service accounts from a single user

**Key Event IDs:**

| Event ID | Description |
|----------|-------------|
| 4769 | Kerberos service ticket requested |

**SIEM Detection Rule (Splunk):**

index=windows EventCode=4769 TicketEncryptionType=0x17
| stats count by src_ip, user, ServiceName
| where count > 5
| sort -count

---

### 2.3 LDAP Enumeration

**What it is:**
Attackers query Active Directory via LDAP to enumerate users, groups, 
computers, and organisational units. This reconnaissance phase helps 
them identify high-value targets like Domain Admins and service accounts.

**Why attackers use it:**
LDAP queries are a normal part of AD operations, making malicious 
enumeration difficult to distinguish from legitimate activity without 
baseline analysis.

**Detection Indicators:**
- Abnormally high volume of LDAP queries from a single host
- LDAP queries outside normal business hours
- Queries specifically targeting privileged groups such as Domain Admins
- Use of tools like BloodHound, AdFind, or ldapsearch

**Key Event IDs:**

| Event ID | Description |
|----------|-------------|
| 4662 | Operation performed on AD object |
| 1644 | LDAP search operation (requires diagnostic logging) |

**SIEM Detection Rule (Splunk):**
index=windows EventCode=4662
| stats count by src_ip, user, ObjectType
| where count > 100
| sort -count

---

### 2.4 Pass the Hash

**What it is:**
Pass the Hash (PtH) is an attack where a threat actor captures an 
NTLM password hash from a compromised system and uses it directly to 
authenticate as that user without knowing the actual password.

**Why attackers use it:**
It allows lateral movement across the network using stolen credentials 
without needing to crack the password.

**Detection Indicators:**
- Event ID 4624 with Logon Type 3 (Network Logon)
- Authentication using NTLM instead of Kerberos
- Logon from an unusual source host for that user account
- Event ID 4776 — NTLM authentication attempt

**Key Event IDs:**

| Event ID | Description |
|----------|-------------|
| 4624 | Successful logon |
| 4776 | NTLM credential validation |

**SIEM Detection Rule (Splunk):**
index=windows EventCode=4624 Logon_Type=3
Authentication_Package=NTLM
| stats count by src_ip, user, host
| where count > 5
---

### 2.5 DCSync Attack

**What it is:**
DCSync is a technique where an attacker simulates the behaviour of a 
Domain Controller to request password hashes for any account in Active 
Directory, including the krbtgt account. With the krbtgt hash an attacker 
can forge Golden Tickets giving them permanent access to the domain.

**Why attackers use it:**
It extracts password hashes for all accounts silently without running 
code on the Domain Controller itself.

**Detection Indicators:**
- Event ID 4662 with specific replication permissions requested
- Replication request originating from a non-Domain Controller machine
- Access to DS-Replication-Get-Changes-All permission

**Key Event IDs:**

| Event ID | Description |
|----------|-------------|
| 4662 | Operation performed on AD object |
| 4624 | Successful logon preceding replication request |

**SIEM Detection Rule (Splunk):**
index=windows EventCode=4662
Properties="1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
OR Properties="1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
| where src_ip NOT IN (list_of_domain_controllers)
| table _time, src_ip, user, Properties
---

## 3. Attack Summary

| Attack | Technique | Key Event IDs | Severity |
|--------|-----------|---------------|----------|
| Password Spraying | Credential Access | 4625, 4771 | High |
| Kerberoasting | Credential Access | 4769 | High |
| LDAP Enumeration | Discovery | 4662, 1644 | Medium |
| Pass the Hash | Lateral Movement | 4624, 4776 | Critical |
| DCSync | Credential Access | 4662 | Critical |

---

## 4. General Recommendations

- Enable advanced audit logging on all Domain Controllers
- Monitor and alert on all privileged group membership changes
- Enforce strong password policies for all service accounts
- Implement Managed Service Accounts to eliminate static passwords
- Restrict NTLM authentication where possible — enforce Kerberos
- Deploy Microsoft Defender for Identity for AD-specific threat detection
- Implement tiered administration model to limit lateral movement
- Conduct regular AD security assessments and permission audits
- Forward all Domain Controller logs to SIEM for centralised monitoring

---

## 5. MITRE ATT&CK Mapping

| Technique | MITRE ID |
|-----------|----------|
| Password Spraying | T1110.003 |
| Kerberoasting | T1558.003 |
| LDAP Enumeration | T1018 |
| Pass the Hash | T1550.002 |
| DCSync | T1003.006 |

---

**Analyst:** Michael Eziuzor | github.com/Eziuzor-SEC  
**Date:** March 2026
