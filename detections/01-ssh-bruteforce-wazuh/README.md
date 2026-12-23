# Detection 01 — Repeated SSH Failed Logins (Wazuh Custom Rule)

**Status:** Rule template ready for lab validation  
**Platform:** Wazuh SIEM (Ubuntu Server)  
**Log Source:** Linux `sshd` / `/var/log/auth.log`  
**MITRE ATT&CK:** `T1110.001` — Brute Force: Password Guessing  
**Rule File:** [`local_rules.xml`](local_rules.xml)

---

## Detection Logic

This custom rule builds on Wazuh's built-in SSH authentication failure rule (`5710` / `5716`) to flag a focused burst of failed logins from the **same source IP** within a short sliding window:

- **Condition:** `6` failed SSH authentication events (`if_matched_sid: 5716`)
- **Correlation key:** `same_source_ip`
- **Time window:** `120` seconds
- **Severity level:** `10` (high)
- **MITRE mapping:** `T1110.001`

> **Note:** Rule IDs in `local_rules.xml` use the custom range (`100000–120000`) so Wazuh upgrades do not overwrite them.

---

## Deployment Steps (Ubuntu Server)

1. Back up the existing file:
   ```bash
   sudo cp /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml.bak
   ```
2. Append the rule group from [`local_rules.xml`](local_rules.xml) into `/var/ossec/etc/rules/local_rules.xml`.
3. Validate syntax with `wazuh-logtest` or check configuration before restarting:
   ```bash
   sudo /var/ossec/bin/wazuh-analysisd -t
   ```
4. Restart the Wazuh manager:
   ```bash
   sudo systemctl restart wazuh-manager
   ```

---

## Validation Plan (Isolated Lab Only)

- Run **6+ intentional failed SSH logins** from an isolated VirtualBox test VM against the Ubuntu Server.
- Confirm rule ID `100100` fires in the Wazuh Dashboard (`Security Events`).
- Record:
  - Triggered alert JSON (sanitized)
  - Source IP and target username
  - Whether any subsequent successful login (`sshd` accepted) occurred
- Capture a screenshot and write the full triage report using [`templates/incident-report-template.md`](../../templates/incident-report-template.md).

---

## False-Positive Considerations

- Automated health checks or misconfigured monitoring scripts retrying SSH keys
- Administrators mistyping passwords from a jump host
- Always verify whether the source IP belongs to an authorized management subnet before blocking.
