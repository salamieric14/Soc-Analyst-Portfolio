# SOC Analyst Portfolio — Eric (Salami Muami)

[![TryHackMe SOC Level 1](https://img.shields.io/badge/TryHackMe-SOC_Level_1-212C42?style=for-the-badge&logo=tryhackme&logoColor=white)](https://github.com/salamieric14/Soc-Analyst-Portfolio/blob/main/certifications/README.md)
[![SIEM](https://img.shields.io/badge/SIEM-Wazuh_Home_Lab-0055FF?style=for-the-badge)](https://github.com/salamieric14/Soc-Analyst-Portfolio/tree/main/labs/01-wazuh-siem-homelab)
[![Live Portfolio](https://img.shields.io/badge/Web_Portfolio-Live-0071E3?style=for-the-badge&logo=vercel&logoColor=white)](https://eric-portfolio-ericmani1.vercel.app)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Connect-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/salami-muami-76a2ba44a/)

**Security Operations (SOC Level 1) · Incident Triage · SIEM Monitoring (Wazuh) · Security-First Full-Stack Engineer**

This repository showcases my **hands-on, evidence-driven SOC investigations**, **Wazuh SIEM home lab**, and **detection engineering exercises**. Every claim is scoped strictly to observed evidence—no fabricated production incidents, no inflated verdicts.

> **Why Full-Stack + SOC?** Because I build web applications and APIs (`Next.js`, `TypeScript`, `Python FastAPI`, `PostgreSQL`), I don't just read alerts—I understand the authentication flows, HTTP headers, databases, and application logs behind them.

---

## Home Lab Architecture (Wazuh SIEM)

My active defensive lab runs **Wazuh** on **Ubuntu Server** inside **Oracle VirtualBox**, built to practice real-world endpoint monitoring, log ingestion, alert tuning, and incident response workflows.

```mermaid
flowchart LR
    subgraph VBox["Oracle VirtualBox (Isolated Lab Network)"]
        W["Windows / Linux Endpoint\n(Planned Wazuh Agent + Sysmon)"]
        A["Attacker VM\n(Planned Isolated Testing)"]
        S["Ubuntu Server\nWazuh Manager · Indexer · Dashboard"]
    end

    W -->|"Agent Telemetry (Port 1514/1515)"| S
    A -.->|"Controlled Attack Simulation"| W
    A -.->|"SSH Brute-Force Test"| S
    S --> R["Alert Triage & MITRE ATT&CK\nIncident Documentation"]
```

See full setup notes and deployment checklist in [`labs/01-wazuh-siem-homelab/`](labs/01-wazuh-siem-homelab/).

---

## Featured SOC Investigations & Labs

| # | Project | Focus & Skills Demonstrated | Status |
|---|---|---|---|
| **01** | [**Windows Authentication Event Triage**](cases/01-windows-authentication-triage/incident-report.md) | Windows Event Viewer Security logs (`4624` / `4625`), Logon Type `2` vs `5`, PID reuse awareness, evidence preservation lessons, inconclusive verdict discipline | **Completed** |
| **Lab 01** | [**Wazuh SIEM Home Lab**](labs/01-wazuh-siem-homelab/) | Ubuntu Server deployment on Oracle VirtualBox, SIEM architecture, planned endpoint onboarding & active-response validation | **Active Lab** |
| **Det 01** | [**SSH Brute-Force Detection (Wazuh)**](detections/01-ssh-bruteforce-wazuh/) | Custom Wazuh XML rule design, MITRE ATT&CK `T1110.001`, alert thresholding, false-positive considerations & validation plan | **Rule Ready** |

---

## Security Engineering & Developer Bridge

Alongside hands-on SOC triage, I build production-grade security tooling and hardened web apps:

| Project | Security Relevance | Links |
|---|---|---|
| [**PulseSOC**](https://github.com/salamieric14/pulsesoc) | Polyglot SOC L1 threat triage console (`Python FastAPI` + `Next.js` + `Recharts`) with NGINX/SSH/Auth log ingestion, MITRE ATT&CK rule engine (`T1190`, `T1110`, `T1548`, `T1059`), brute-force correlation, `pytest` CI & Markdown incident reports | [Repository](https://github.com/salamieric14/pulsesoc) |
| [**SentinelGate**](https://github.com/salamieric14/sentinelgate) | Multi-tenant B2B SaaS portal with salted `scrypt` auth, HMAC-signed `HttpOnly` sessions, server-enforced RBAC, immutable security audit trail & Supabase RLS | [Live Demo](https://sentinelgate-ericmani1.vercel.app) · [Repository](https://github.com/salamieric14/sentinelgate) |

---

## Repository Structure

```text
Soc-Analyst-Portfolio/
├── README.md
├── cases/
│   └── 01-windows-authentication-triage/
│       └── incident-report.md       # Evidence-based Windows 4624/4625 triage
├── labs/
│   └── 01-wazuh-siem-homelab/
│       └── README.md                # Ubuntu Server + VirtualBox Wazuh architecture
├── detections/
│   └── 01-ssh-bruteforce-wazuh/
│       ├── README.md                # MITRE T1110.001 detection card
│       └── local_rules.xml          # Starter custom Wazuh XML rules
├── templates/
│   └── incident-report-template.md  # Standardized SOC L1 triage report template
└── certifications/
    └── README.md                    # Education & completed training
```

---

## Core Skills Matrix

| Domain | Capabilities |
|---|---|
| **SOC & Log Analysis** | Alert triage, Windows Security Event IDs (`4624`, `4625`, `4740`), SSH/NGINX/auth log review, timeline reconstruction, IOC handling, evidence preservation |
| **SIEM & Lab Platforms** | Wazuh (Ubuntu Server on Oracle VirtualBox), custom XML rule authoring, MITRE ATT&CK mapping |
| **Application & Web Security** | OWASP Top 10 mitigation, RBAC, salted `scrypt` password hashing, HMAC-signed `HttpOnly` sessions, Supabase RLS, audit logging |
| **Engineering & Automation** | Python (`FastAPI`, `pytest`), TypeScript, Next.js, React, SQL/PostgreSQL, GitHub Actions CI |

> *Skills listed above reflect work demonstrated across this repository and linked projects.*

---

## Education & Training

See [`certifications/README.md`](certifications/README.md) for verified education and completed training tracks.

---

## Contact

- **GitHub:** [@salamieric14](https://github.com/salamieric14)
- **LinkedIn:** [Salami Muami](https://www.linkedin.com/in/salami-muami-76a2ba44a/)
- **Web Portfolio:** [eric-portfolio-ericmani1.vercel.app](https://eric-portfolio-ericmani1.vercel.app)
- **Email:** [salami.eric32@gmail.com](mailto:salami.eric32@gmail.com)
