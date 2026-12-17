# Lab Architecture

A self-contained, 5-machine Active Directory environment for safe, authorized
attack-and-detect exercises. Everything runs on an isolated host-only network
with **no route to production or the internet** for the attack traffic.

## Topology

```
                    ┌─────────────────────────────────────────┐
                    │        Isolated lab network (host-only)  │
                    │             10.10.10.0/24                 │
                    └─────────────────────────────────────────┘
   ┌───────────────┐   ┌───────────────┐   ┌───────────────┐
   │  DC01         │   │  SRV01        │   │  WS01         │
   │  Domain       │   │  Member srv   │   │  Workstation  │
   │  Controller   │   │  (SQL / file, │   │  (Win 10/11,  │
   │  Win Server   │   │   service     │   │   domain-     │
   │  (AD DS, DNS) │   │   accounts)   │   │   joined)     │
   │  10.10.10.10  │   │  10.10.10.20  │   │  10.10.10.30  │
   └───────┬───────┘   └───────┬───────┘   └───────┬───────┘
           │                   │                   │
           │  Sysmon + WEF     │  Sysmon + WEF     │  Sysmon + WEF
           └───────────────────┴───────┬───────────┘
                                        ▼
                             ┌─────────────────────┐
                             │  WEC01 / WAZUH        │
                             │  Windows Event        │
                             │  Collector + Wazuh    │
                             │  manager (SIEM)       │
                             │  10.10.10.40          │
                             └──────────┬────────────┘
                                        │
                             ┌──────────▼────────────┐
                             │  ATTACK01 (Kali/Linux) │
                             │  operator box          │
                             │  10.10.10.50           │
                             └────────────────────────┘
```

## The five machines

| Host | Role | OS | Purpose |
|------|------|----|---------|
| **DC01** | Domain Controller | Windows Server 2019/2022 | AD DS, DNS, the domain `lab.local`; holds krbtgt, replication rights, NTDS.dit. |
| **SRV01** | Member server | Windows Server 2019/2022 | Hosts service accounts with SPNs (kerberoastable), a file share, optional SQL. |
| **WS01** | Workstation | Windows 10/11 | Domain-joined endpoint; the usual foothold / lateral-movement target. |
| **WEC01** | Collector + SIEM | Windows Server + Wazuh | Windows Event Collector (WEF) forwards logs; **Wazuh** indexes them and runs the Sigma-derived detections. |
| **ATTACK01** | Operator | Kali / Debian | Where authorized attack tooling (e.g. Impacket) is run against the lab, under an explicit engagement scope. |

## Telemetry pipeline

1. **Sysmon** (with a tuned config) on DC01/SRV01/WS01 produces rich
   process-creation, network-connection and image-load events.
2. **Audit policy** is hardened to emit the Security events the detections
   rely on (4624/4625, 4662, 4768/4769, 4742, 5805, …).
3. **Windows Event Forwarding (WEF)** ships events to **WEC01**.
4. **Wazuh** ingests the collected channel, and the **Sigma rules** in
   [`detections/sigma/`](../detections/sigma) are converted to Wazuh rules
   (via `sigma convert`/`sigmac`, or hand-mapped) to alert on the 12 techniques.

## Design principles

- **Isolation first** — attack traffic never leaves the host-only segment.
- **Detections live as code** — rules are Sigma YAML in version control and
  validated in CI (`tools/validate_sigma.py`); the Wazuh deployment is derived
  from them, not hand-edited in the console.
- **Reproducible** — the build is scripted (see [`../lab/`](../lab)) so the lab
  can be torn down and rebuilt to a known-good state between exercises.

See [`attack-matrix.md`](attack-matrix.md) for the 12 techniques exercised and
[`detection-coverage.md`](detection-coverage.md) for which rule catches which.
