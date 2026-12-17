# Building the Lab

This prototype ships the **lab design and the detection content**, not a
one-click installer. Below is the build recipe the architecture assumes. Stand
it up only on an **isolated, host-only network** you own and are authorized to
test.

## Prerequisites

- A hypervisor: VirtualBox, Hyper-V, VMware, or Proxmox.
- Provisioning: **Vagrant** + **Ansible** (Windows modules over WinRM), or the
  equivalent manual steps.
- Evaluation Windows Server / Windows 11 ISOs, and a Kali image for the
  operator box.
- Enough RAM: ~16 GB is comfortable for 5 VMs (DC 2 GB, others 2–4 GB each).

## Suggested starting points

Rather than reinvent the build, these open projects are good bases to adapt:

- **GOAD (Game of Active Directory)** — a vulnerable multi-DC AD lab.
- **DetectionLab** — AD + Windows logging + a SIEM, wired for detection work.
- **Microsoft evaluation VMs** + a small Ansible role set.

Pick one, then layer this repo's **Sysmon config, audit policy, and Sigma
rules** on top so the telemetry matches the detections.

## Build order

1. **Network** — create a host-only / internal network (`10.10.10.0/24`), no
   NAT for the attack path. Give ATTACK01 a separate management path if needed.
2. **DC01** — install AD DS + DNS, create the `lab.local` domain.
3. **SRV01 / WS01** — join the domain; on SRV01 create the SPN-bearing service
   accounts listed in `inventory.example.yml` (these are intentionally
   kerberoastable for exercise #1).
4. **Logging** — deploy Sysmon with a tuned config and apply the hardened audit
   policy to every Windows host (so 4662/4768/4769/4742/5805 are emitted).
5. **WEC01** — set up Windows Event Forwarding subscriptions and install the
   **Wazuh** manager; point agents/forwarders at it.
6. **Detections** — convert the Sigma rules in
   [`../detections/sigma/`](../detections/sigma) into Wazuh rules and load them:

   ```bash
   # validate first (CI runs this too)
   python ../tools/validate_sigma.py

   # convert with the Sigma CLI (one approach)
   pip install sigma-cli pysigma-backend-...   # choose a Wazuh/Elastic backend
   sigma convert -t <backend> -p <pipeline> ../detections/sigma/
   ```

7. **ATTACK01** — install the authorized tooling. Run attacks **only** within
   the documented engagement scope and only against this isolated lab.

## Resetting between exercises

Snapshot every VM in a known-good state after step 6. After an exercise, revert
to the snapshot so each run starts from an identical baseline — this is also
what makes the false-positive measurement in
[`../docs/detection-coverage.md`](../docs/detection-coverage.md) repeatable.

## Safety

- Keep the lab air-gapped from production and the internet on the attack path.
- Never reuse real credentials, hostnames, or domain names.
- This repository contains **no exploit code** — only lab infrastructure
  description and defensive detection content.
