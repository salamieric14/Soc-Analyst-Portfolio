# DET-002 — Suspicious PowerShell Command-Line Activity

> **Simulated detection engineering exercise.** This analytic is designed for lab evaluation and is not represented as deployed or production tested. Test data below is fictional.

## 1. Objective

Identify PowerShell process launches whose command line contains common indicators of obfuscated or download-oriented execution. The rule is intended to surface activity for analyst review; a match alone does not prove malicious behavior.

## 2. Data and prerequisites

The examples use process creation telemetry:

- **Windows Security:** Event ID 4688, with process command-line auditing enabled.
- **Sysmon:** Event ID 1, with process creation logging enabled.
- Normalize to: event time, host, user, image, parent image, and full command line.

Command-line collection can expose sensitive information. Enable and retain it according to organizational policy.

## 3. Detection logic

### Sigma

```yaml
title: Suspicious PowerShell Encoded or Download Command
id: 2b52ed1d-b188-49ce-9ad4-ea98d55ba028
status: experimental
description: Detects PowerShell launches containing common encoded-command or download indicators for analyst review.
logsource:
  category: process_creation
  product: windows
detection:
  selection_image:
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
  selection_encoded:
    CommandLine|contains:
      - ' -enc '
      - ' -encodedcommand '
      - ' /enc '
  selection_download:
    CommandLine|contains:
      - 'downloadstring'
      - 'downloadfile'
      - 'invoke-webrequest'
      - ' iwr '
  condition: selection_image and (selection_encoded or selection_download)
falsepositives:
  - Approved software deployment or administration scripts
  - IT troubleshooting and software installation
  - Security testing and training labs
level: medium
tags:
  - attack.execution
  - attack.t1059.001
```

### Microsoft Sentinel / KQL

This example assumes a normalized `DeviceProcessEvents` table. Adapt field names and data source to your environment.

```kusto
DeviceProcessEvents
| where FileName in~ ("powershell.exe", "pwsh.exe")
| extend Cmd = tolower(ProcessCommandLine)
| where Cmd matches regex @"(^|\s)(-|/)(enc|encodedcommand)(\s|$)"
    or Cmd contains "downloadstring"
    or Cmd contains "downloadfile"
    or Cmd contains "invoke-webrequest"
| project Timestamp, DeviceName, AccountName, FileName,
          InitiatingProcessFileName, ProcessCommandLine
| order by Timestamp desc
```

## 4. Synthetic test cases

| Case | Example command line | Expected |
|---|---|---|
| Encoded flag | `powershell.exe -NoProfile -EncodedCommand RwBlAHQALQBEAGEAdABhAA==` | Match |
| Download method | `powershell.exe -Command "Invoke-WebRequest -Uri https://example.invalid/file"` | Match |
| Routine command | `powershell.exe -NoProfile -Command "Get-Service"` | No match |
| Similar text in a path | `powershell.exe -File "C:\\Admin\\downloadfile-report.ps1"` | Match; review needed |

The examples are strings for rule testing only. No command should be executed as part of this exercise.

## 5. Triage guidance

For a match, review:

1. Parent process and process tree.
2. User, host role, and whether the activity aligns with an approved change or software deployment.
3. Full command line and script path, following local access controls for sensitive data.
4. Related network connections, file writes, and subsequent process launches.
5. Whether the event is isolated or repeated across hosts.

Record corroborating evidence and benign explanations before assigning severity or escalating.

## 6. Limitations and tuning

- Encoded PowerShell has legitimate administrative uses; the encoded flag alone is not a verdict.
- Download-related strings can occur in approved scripts or even in benign filenames.
- Obfuscation can evade simple string matching, and command lines may be truncated or unavailable.
- The Sigma selection and KQL example are starter logic. Validate field mapping, escaping, and event coverage against the target SIEM before operational use.
- Tune with known administration tooling and approved change windows. Avoid broad exclusions that hide activity from unexpected users or hosts.

## 7. MITRE ATT&CK

**Provisional mapping:** T1059.001 — Command and Scripting Interpreter: PowerShell. The match identifies PowerShell command-line behavior; it does not establish adversary activity or intent.

## 8. Validation record

- **Rule status:** Experimental, lab exercise.
- **Synthetic logic check:** Evaluated six fictional process-creation examples against the encoded-flag and download-string conditions represented by the Sigma and KQL logic. Both logic checks matched the expected outcome for all six examples (6/6).
- **Coverage:** Encoded command flag (match), download-related command (match), routine `Get-Service` command (no match), download-related text in a script filename (match/false positive), authorized encoded deployment command (match for analyst review), and a non-PowerShell process (no match).
- **Interpretation:** The filename and authorized deployment examples are expected alerts that demonstrate tuning needs; they are not detection failures.
- **Validation limit:** This was a semantic check of the rule conditions using synthetic strings. The Sigma rule was not run through a Sigma backend, and the KQL was not executed in Microsoft Sentinel. Field mapping, parser acceptance, and behavior against actual event records remain unverified.
- **Deployment status:** Not deployed.
- **Next validation step:** Validate the Sigma syntax with the intended backend and run the KQL against representative, authorized process-creation events in a disposable SIEM lab. Record parser results, matches, misses, and tuning changes.

## References

- SigmaHQ rule specification and Windows process-creation rules.
- Microsoft Learn — DeviceProcessEvents schema.
- MITRE ATT&CK — T1059.001, PowerShell.
