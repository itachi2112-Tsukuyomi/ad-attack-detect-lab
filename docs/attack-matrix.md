# Attack Matrix — 12 Techniques Mapped to MITRE ATT&CK

The lab exercises **12 authorized attacks** against the isolated AD environment.
This document describes each at the **conceptual / ATT&CK level** and names the
telemetry it generates and the detection that covers it. It is intentionally
**not** an exploitation playbook — it contains no attack commands. The point of
the lab is the *detection* engineering; the offensive steps are run only inside
the isolated network under an explicit engagement scope, using standard,
publicly documented tooling (e.g. Impacket) by name.

| # | Technique | ATT&CK ID | Tactic | Key telemetry | Detection rule |
|---|-----------|-----------|--------|---------------|----------------|
| 1 | Kerberoasting | T1558.003 | Credential Access | 4769 RC4 TGS for non-machine SPN | `01_kerberoasting.yml` |
| 2 | AS-REP Roasting | T1558.004 | Credential Access | 4768 with PreAuthType 0 | `02_asrep_roasting.yml` |
| 3 | Pass-the-Hash | T1550.002 | Lateral Movement | 4624 Type 3 NTLM, KeyLength 0 | `03_pass_the_hash.yml` |
| 4 | Pass-the-Ticket | T1550.003 | Lateral Movement | 4769 ticket reuse / address anomaly | `04_pass_the_ticket.yml` |
| 5 | Golden Ticket | T1558.001 | Credential Access | 4769 without matching 4768; odd lifetimes | `05_golden_ticket.yml` |
| 6 | DCSync | T1003.006 | Credential Access | 4662 replication GUIDs from non-DC | `06_dcsync.yml` |
| 7 | DCShadow | T1207 | Defense Evasion | 4742 rogue GC SPN on non-DC | `07_dcshadow.yml` ⚠ |
| 8 | NTDS.dit extraction | T1003.003 | Credential Access | vssadmin / ntdsutil ifm / ntds.dit | `08_ntds_dump.yml` |
| 9 | LLMNR/NBT-NS poisoning | T1557.001 | Credential Access | UDP 5355/137 responder + NTLM spike | `09_responder_llmnr.yml` |
| 10 | Zerologon (CVE-2020-1472) | T1068 | Privilege Escalation | 5805 auth burst + 4742 machine pw change | `10_zerologon.yml` |
| 11 | Unconstrained delegation abuse | T1558 / T1134 | Cred. Access / Priv. Esc. | 4624 DC machine acct → delegation host + spooler | `11_unconstrained_delegation.yml` ⚠ |
| 12 | Password spraying | T1110.003 | Credential Access | 4625 many accounts, one source | `12_password_spraying.yml` |

⚠ = rule shipped as `experimental` (see [detection-coverage.md](detection-coverage.md)).

## Tooling referenced (by name only)

The attacks are performed with standard, publicly available offensive-security
tooling used in authorized red-team work — for example **Impacket**
(`secretsdump`, `GetUserSPNs`, `ntlmrelayx`), **Rubeus**, **mimikatz**,
**Responder**, and **CrackMapExec**. The lab documents *which tool maps to which
technique* so the defender knows what the telemetry should look like; it does
not reproduce their invocations.

## Why map to ATT&CK?

Expressing each exercise as an ATT&CK technique lets the detection coverage be
measured against a shared, external framework, communicated to stakeholders in
a common language, and compared with public detection content (SigmaHQ, the
ATT&CK data sources) rather than living only as tribal knowledge.
