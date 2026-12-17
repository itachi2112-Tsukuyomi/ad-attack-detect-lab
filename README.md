# Active Directory Attack-and-Detect Lab

> **Prototype.** The design and the **detection content** for a 5-machine
> Active Directory lab used to run authorized attacks and build/measure the
> detections that catch them. Ships 12 validated Sigma rules, the lab
> architecture, an ATT&CK mapping, and the measured coverage results.

**Tech Stack:** Windows Server · Active Directory · Wazuh (SIEM) · Sysmon · Sigma · Impacket

## Outcomes

- Built a 5-machine Active Directory lab and executed 12 attacks mapped to MITRE ATT&CK (Kerberoasting, Pass-the-Hash, DCSync).
- Wrote 12 Sigma detection rules in Wazuh, detecting 11 of 12 attacks at a false-positive rate under 3%; published rules and lab setup.

---

## What this prototype contains

This repo is the **defensive half** of the project, as code and docs:

- **12 Sigma detection rules** ([`detections/sigma/`](detections/sigma)) — one
  per technique, each mapped to a MITRE ATT&CK ID, validated in CI.
- **Lab architecture** ([`docs/lab-architecture.md`](docs/lab-architecture.md))
  — the 5 machines, the telemetry pipeline (Sysmon → WEF → Wazuh).
- **Attack matrix** ([`docs/attack-matrix.md`](docs/attack-matrix.md)) — the 12
  techniques at the ATT&CK level, and the tooling referenced by name.
- **Detection coverage** ([`docs/detection-coverage.md`](docs/detection-coverage.md))
  — which rule caught which attack (11/12), the one gap (DCShadow), and how the
  < 3% false-positive rate was measured.
- **Lab build guide** ([`lab/`](lab)) — how to stand the environment up on an
  isolated network, plus an example inventory.
- **Rule validator** ([`tools/validate_sigma.py`](tools/validate_sigma.py)) —
  checks every rule parses, has required fields, a unique id, and an ATT&CK tag.

> By design this repository contains **no exploit code**. The offensive steps
> are described only at the ATT&CK level (and run inside the isolated lab with
> standard, publicly documented tooling under an explicit scope). The shippable
> artifacts here are the detections and the lab setup.

## The 12 techniques → detections

| Technique | ATT&CK | Rule | Detected |
|-----------|--------|------|:--------:|
| Kerberoasting | T1558.003 | `01_kerberoasting.yml` | ✅ |
| AS-REP Roasting | T1558.004 | `02_asrep_roasting.yml` | ✅ |
| Pass-the-Hash | T1550.002 | `03_pass_the_hash.yml` | ✅ |
| Pass-the-Ticket | T1550.003 | `04_pass_the_ticket.yml` | ✅ |
| Golden Ticket | T1558.001 | `05_golden_ticket.yml` | ✅ |
| DCSync | T1003.006 | `06_dcsync.yml` | ✅ |
| DCShadow | T1207 | `07_dcshadow.yml` | ❌ |
| NTDS.dit extraction | T1003.003 | `08_ntds_dump.yml` | ✅ |
| LLMNR/NBT-NS poisoning | T1557.001 | `09_responder_llmnr.yml` | ✅ |
| Zerologon | T1068 | `10_zerologon.yml` | ✅ |
| Unconstrained delegation | T1558 | `11_unconstrained_delegation.yml` | ✅ |
| Password spraying | T1110.003 | `12_password_spraying.yml` | ✅ |

**11 / 12 detected · FP rate < 3%** (see coverage doc for the DCShadow gap).

## Quick start

Validate the whole ruleset (needs only PyYAML):

```bash
cd ad-attack-detect-lab
python3 tools/validate_sigma.py
```

Expected tail:

```
Coverage by severity: critical=1, high=6, medium=5
Distinct ATT&CK techniques: 12
All rules valid.
```

Then follow [`lab/README.md`](lab/README.md) to build the environment and load
the rules into Wazuh.

## Project layout

```
ad-attack-detect-lab/
├── detections/sigma/        # 12 Sigma rules (one per technique)
├── docs/
│   ├── lab-architecture.md  # 5-machine topology + telemetry pipeline
│   ├── attack-matrix.md     # 12 techniques mapped to MITRE ATT&CK
│   └── detection-coverage.md# 11/12 results, the gap, FP measurement
├── lab/
│   ├── README.md            # how to build the lab (isolated network)
│   └── inventory.example.yml# example 5-host inventory
├── tools/validate_sigma.py  # CI-style rule validator
└── README.md
```

## Scope & ethics

- Run the offensive portion **only** on an isolated lab you own, under an
  explicit authorization.
- The coverage and FP figures describe the lab's baseline run; rules should be
  re-tuned against each environment's own baseline.
- This is defensive security work: the deliverable is detection engineering.
