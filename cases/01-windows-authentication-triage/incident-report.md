# Windows Authentication Event Triage

## Case summary

**Case type:** Defensive Windows event-log triage  
**Environment:** Personal Windows workstation / WORKGROUP  
**Status:** Closed as inconclusive; no compromise established  
**Data source:** Windows Event Viewer — Security log  
**Analyst:** Portfolio training exercise

## Objective

Review Windows Security events 4624 (successful logon) and 4625 (failed logon), interpret the logon type and process context, and decide whether the available evidence supports a brute-force or compromise finding.

## Evidence observed

### Earlier failed interactive logons

During the initial review, the analyst observed 10 events with Event ID 4625. The same human account name appeared repeatedly. Three sampled timestamps were:

- 2026-12-20 00:40:28
- 2026-12-20 00:41:00
- 2026-12-20 00:41:23

The sampled events occurred within approximately 55 seconds. One inspected event showed:

- Account name: `Eric De Great`
- Logon type: `2` (interactive)
- Failure reason: unknown user name or bad password
- Source network address: `-`
- Workstation: `ERIC-DE-GREAT`

**Interpretation:** This is a repeated local interactive authentication-failure pattern that warrants review. The available details do not establish a remote source or prove malicious intent.

### Separate service-logon event

After the Security log was cleared during the exercise, new events were generated. A later inspected Event ID 4625 showed:

- Timestamp: 2026-12-21 11:10:11 (local time as displayed by Event Viewer)
- Account name: `ERIC-DE-GREAT$`
- Logon type: `5` (service)
- Failure reason: unknown user name or bad password
- Logon process: `User32`
- Authentication package: `Negotiate`
- Process ID: `0xac8` (decimal 2760)
- Process image: `C:\Windows\System32\svchost.exe`

The analyst separately observed PID 2760 associated with the `UserManager` service, running as `LocalSystem`. This is contextual evidence only: PID reuse and timing mean it does not, by itself, prove that UserManager caused the earlier event.

A separate Event ID 4624 for `ERIC-DE-GREAT$` with logon type 5 was also observed. The evidence collected did not establish that it was the successful counterpart to the failed service logon.

## Analysis

- Event ID 4625 records a failed logon; Event ID 4624 records a successful logon.
- Logon type 2 indicates an interactive logon; logon type 5 indicates a service logon.
- The earlier cluster of 10 failed type-2 events against the same account within roughly a minute is suspicious enough to investigate further, but does not alone prove brute force.
- The later type-5 service failure concerns the computer-style account `ERIC-DE-GREAT$` and should be treated as a separate event unless correlation evidence links it to the earlier interactive failures.
- No source IP was recorded in the inspected interactive event.
- The Security log was accidentally cleared during this training exercise. The original event set was not recoverable from the archive location checked, so the later events are a new sample and must not be presented as the original evidence.

## Verdict

**Inconclusive — suspicious repeated local authentication failures observed; compromise not confirmed.**

The available evidence is insufficient to confirm a brute-force attack or successful account compromise. The service-logon failure is a separate event and may be consistent with a Windows service authentication issue.

## Recommended next steps

1. Preserve exported Security event logs before further investigation.
2. Review the full XML for relevant 4624 and 4625 events, including target account, logon type, timestamp, workstation, source address, process and status/substatus.
3. Correlate the same account and time window; do not assume unrelated events belong to one sequence.
4. Review account lockout events (for example, 4740 where auditing records it) and relevant service/application logs.
5. If repeated failures recur, determine whether they are expected user activity, a misconfigured service, or unauthorized attempts before containment or escalation.

## Lessons learned

- Preserve evidence; do not clear Security logs during an investigation.
- Distinguish interactive logons from service logons.
- A familiar Windows executable path is not proof that activity is benign.
- A PID is time-sensitive and can be reused.
- State limitations clearly and avoid claiming compromise without corroborating evidence.

## Reproduction notes

This report documents a hands-on learning exercise on a personal Windows system. It is not a production incident, and no claim is made that an attacker accessed the device.
