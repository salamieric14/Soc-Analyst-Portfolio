# Lab 01 — Wazuh SIEM Home Lab (Ubuntu Server on Oracle VirtualBox)

**Status:** Active — core Wazuh server running  
**Hypervisor:** Oracle VirtualBox  
**SIEM Host OS:** Ubuntu Server  
**Platform:** Wazuh (Manager, Indexer, Dashboard)

---

## Objective

Deploy and operate a self-hosted **Wazuh SIEM** environment to practice:

- Centralized log collection and agent management
- Alert triage and false-positive reduction
- Custom XML rule and decoder authoring
- MITRE ATT&CK technique mapping
- Evidence-based SOC Level 1 incident reporting

---

## Architecture

```mermaid
flowchart TD
    V["Oracle VirtualBox Host-Only / Internal Network"]
    U["Ubuntu Server VM\nWazuh Manager · Indexer · Dashboard"]
    W["Endpoint VM (Next)\nWindows 10/11 + Sysmon + Wazuh Agent"]
    L["Endpoint VM (Optional)\nLinux + Wazuh Agent"]
    K["Attacker VM (Next)\nControlled Lab Testing Only"]

    V --- U
    W -->|"Agent Events (TCP 1514 / 1515)"| U
    L -->|"Agent Events (TCP 1514 / 1515)"| U
    K -.->|"Isolated Brute-Force & Recon Tests"| U
    K -.->|"Isolated Endpoint Tests"| W
```

---

## Completed Milestones

- [x] Provisioned Ubuntu Server VM in Oracle VirtualBox
- [x] Installed and verified running Wazuh server stack
- [x] Designed SOC documentation repository & standardized triage template
- [x] Authored starter custom SSH brute-force detection rule ([`detections/01-ssh-bruteforce-wazuh/`](../../detections/01-ssh-bruteforce-wazuh/))

---

## Next Hands-On Milestones

- [ ] Attach a dedicated **Host-Only / Internal** VirtualBox network adapter for safe attack simulations
- [ ] Capture sanitized dashboard screenshot showing Wazuh manager status (`screenshots/wazuh-dashboard-overview.png`)
- [ ] Onboard a Windows endpoint with **Sysmon** and the Wazuh agent
- [ ] Trigger a controlled SSH brute-force test and validate custom rule alerts
- [ ] Publish completed SOC L1 incident report using [`templates/incident-report-template.md`](../../templates/incident-report-template.md)

---

## Safety & Hygiene Notes

- Keep all attack simulations strictly inside an isolated VirtualBox network.
- Never publish public IPs, real credentials, API tokens, or personal workstation data in screenshots or logs.
- Export raw alert JSON and rule XML before resetting or clearing any lab logs.
