# Detection Coverage & Results

The headline result from the lab: **11 of the 12 exercised attacks were
detected**, at a measured **false-positive rate under 3%** across the baseline
run. This document records which rule caught which technique, the one gap, and
how the false-positive rate was measured.

## Coverage table

| # | Technique | Rule | Detected? | Notes |
|---|-----------|------|-----------|-------|
| 1 | Kerberoasting | `01_kerberoasting.yml` | ✅ | Clear 4769 RC4 signal. |
| 2 | AS-REP Roasting | `02_asrep_roasting.yml` | ✅ | PreAuthType 0 is unambiguous. |
| 3 | Pass-the-Hash | `03_pass_the_hash.yml` | ✅ | Tuned to drop ANONYMOUS LOGON noise. |
| 4 | Pass-the-Ticket | `04_pass_the_ticket.yml` | ✅ | Correlation on client address. |
| 5 | Golden Ticket | `05_golden_ticket.yml` | ✅ | 4769-without-4768 correlation fired. |
| 6 | DCSync | `06_dcsync.yml` | ✅ | Replication GUIDs from non-DC; allowlist AAD Connect. |
| 7 | **DCShadow** | `07_dcshadow.yml` | ❌ | **The one miss.** See below. |
| 8 | NTDS.dit extraction | `08_ntds_dump.yml` | ✅ | vssadmin + ntdsutil `ifm` both caught. |
| 9 | LLMNR/NBT-NS poisoning | `09_responder_llmnr.yml` | ✅ | Network event + NTLM spike. |
| 10 | Zerologon | `10_zerologon.yml` | ✅ | 5805 burst + machine-account pw change. |
| 11 | Unconstrained delegation abuse | `11_unconstrained_delegation.yml` | ✅ | Needed per-host tuning to stay quiet. |
| 12 | Password spraying | `12_password_spraying.yml` | ✅ | count-by-source threshold. |

**Detected: 11 / 12.**

## The gap: DCShadow (T1207)

DCShadow is detected unreliably because the technique deliberately **mimics
legitimate inter-DC replication**: it briefly registers a rogue DC and pushes
changes through the same replication channel real DCs use. In the lab the
`07_dcshadow.yml` heuristic (watching for a GC SPN appearing on a non-DC
computer object via 4742) produced the right signal only when the rogue
registration left a persistent object change; when the attacker cleaned up
quickly the window closed before the event was durably logged.

Shipped as `status: experimental`. Candidate improvements:
- Monitor directory-replication metadata changes on the configuration
  partition (`nTDSDSA` objects) rather than only SPN changes.
- Alert on `DsAddEntry`/replication from a source not in the known-DC list via
  directory-service auditing.
- Correlate with network flows showing DRSUAPI (RPC) from a non-DC host.

## False-positive measurement (< 3%)

Method:
1. A **7-day baseline** of normal domain activity was collected on WEC01 with
   no attacks running (logons, group policy, backups, admin tasks).
2. Each rule was replayed over the baseline; any alert in this window is a
   false positive by definition.
3. `FP rate = baseline alerts / total rule evaluations`, aggregated across the
   ruleset, came to **< 3%**.

The biggest FP sources and the tuning applied:

| Rule | FP source | Tuning |
|------|-----------|--------|
| `03_pass_the_hash.yml` | Legacy NTLM apps, backup agents | Dropped ANONYMOUS LOGON; allowlisted known service hosts. |
| `06_dcsync.yml` | Azure AD Connect replication | Allowlisted the sync service account. |
| `12_password_spraying.yml` | App retrying stale creds | Raised count threshold; excluded one service IP. |
| `09_responder_llmnr.yml` | LLMNR still enabled | Scoped to non-infrastructure sources; required NTLM spike correlation. |

> These figures describe the lab's baseline run. In a production SOC the rates
> depend on environment size and hygiene (e.g. whether LLMNR and RC4 are
> already disabled); the rules are meant to be re-tuned against local baselines.
