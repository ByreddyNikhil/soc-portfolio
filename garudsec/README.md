# 06 — GarudSec Cyber Range: defensive tabletop

## Scenario: unexpected removable device

The ASUS ZenBook Pro Duo (Windows 11 Pro) is the only physical lab workstation. The planned isolated Hyper-V lab uses virtual endpoints and a SIEM/log collector on the Duo; no ASUS TUF or Raspberry Pi is required. Phase 01 here is offline: synthetic endpoint records only. No USB payload, malware, live compromise, or connection to a production network.

```mermaid
flowchart LR
  subgraph Duo[ASUS ZenBook Pro Duo - planned isolated Hyper-V lab]
    W[Windows endpoint VM] --> P[SIEM / log collector VM]
    L[Linux endpoint VM] --> P
    P --> A[Analyst: triage and report]
  end
```

## Analyst challenge

Read [timeline.csv](timeline.csv) and produce an incident report:
1. Identify the first unusual host event and correlate it with subsequent endpoint telemetry.
2. List affected assets and indicators. Distinguish observations from hypotheses.
3. Identify the evidence gap that prevents an assertion of compromise.
4. Propose authorized containment and recovery steps, including evidence preservation.
5. Give an executive summary, timeline, impact, root-cause confidence and improvement suggestions.

## Scoring (100)

| Category | Points |
|---|---:|
| Correct evidence-based timeline | 25 |
| Scope and correlation | 25 |
| Compromise uncertainty and evidence gaps | 20 |
| Containment and recovery rationale | 20 |
| Clear documentation | 10 |

### Check your work (after completing the exercise)

Expected evidence: WORKSTATION-A records a new USB device, then a new process event and an outbound connection to a reserved example address. A causal relationship is not proven; no captured process command line or USB contents are supplied. WORKSTATION-B has only baseline telemetry, so it is not confirmed affected. Preserve logs, validate process details, check device inventory, and escalate according to lab procedures. Do not open unknown media or access unauthorized systems.

Next phase: build an isolated network, collect logs from owned virtual machines and use benign, non-executing test events.
