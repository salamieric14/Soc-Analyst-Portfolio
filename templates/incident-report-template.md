# SOC L1 Incident Triage Report — [Case Title]

## 1. Case Summary

| Field | Value |
|---|---|
| **Case ID** | `CASE-YYYY-XXX` |
| **Date / Time (UTC)** | `YYYY-MM-DD HH:MM UTC` |
| **Environment** | Lab / Training (clearly label if simulated) |
| **Data Source** | Wazuh SIEM / Windows Event Viewer / Firewall / Web Logs |
| **Severity** | Low / Medium / High / Critical |
| **Verdict** | True Positive / False Positive / Benign True Positive / Inconclusive |
| **MITRE ATT&CK** | e.g., `T1110.001` — Password Guessing |

---

## 2. Executive Summary

Write 2–4 crisp sentences summarizing what triggered the alert, what the evidence showed, and the recommended action.

---

## 3. Timeline of Observed Events

| Timestamp (UTC) | Source / Host | Event ID / Rule ID | Summary |
|---|---|---|---|
| `YYYY-MM-DD HH:MM:SS` | | | |

---

## 4. Evidence & Technical Analysis

Include **sanitized** raw log excerpts, alert JSON, or screenshots. Clearly separate:
- **Observed facts** (directly backed by logs)
- **Hypotheses / context** (things that need corroboration)
- **Limitations** (missing logs, cleared events, clock skew, etc.)

---

## 5. Indicators of Compromise (IOCs)

| Type | Value (Defanged) | Context |
|---|---|---|
| IPv4 / Domain / Hash / User | `e.g., 192.0.2[.]10` | |

---

## 6. Containment & Remediation Recommendations

1. **Immediate (Containment):**
2. **Short-Term (Investigation / Hardening):**
3. **Long-Term (Detection Tuning):**

---

## 7. Lessons Learned

- Document any detection gaps, false-positive tuning ideas, or evidence-handling improvements.
