---
id: alert-triage-methodology
title: Evidence-based alert triage and correlation methodology
mitre_ids: []
tactics: []
platforms: [Linux, Windows]
wazuh_rules: []
nist_csf: [DE.AE-02, DE.AE-03, DE.AE-04, DE.AE-06, DE.AE-07, DE.AE-08, RS.AN-03, RS.AN-06, RS.AN-07, RS.MA-02, RS.MA-03]
---
# Evidence-based alert triage and correlation methodology

## Scope and triggers
Applies to every Wazuh alert investigated with the assistant. The goal is a verdict (true positive, benign true positive,
false positive, undetermined) supported by evidence that the analyst can verify.

## Triage (first 15 minutes)
1. Read the rule that fired: its conditions, its parent rules, its frequency and timeframe, its MITRE mapping. Know what
   the rule actually detects before interpreting the alert.
2. Extract entities: agent, users, source and destination IPs, processes, hashes, domains, URLs, CVEs.
3. Correlate alerts sharing an entity within a time window: same agent, same user, same source IP. A sequence such as
   repeated authentication failures, then a success, then suspicious commands, raises priority; the sequence alone does
   not prove compromise.

## Investigation
- Verify every hypothesis against raw events in the SIEM (wazuh-alerts-* and wazuh-archives-*), not only against alert
  summaries. Each conclusion must cite the events that support it.
- Look for evidence that refutes the hypothesis as actively as evidence that supports it (benign parent process, known
  administration host, deployment tool, scheduled maintenance).
- Use the knowledge base to understand techniques and equivalent detection logic (Sigma, Elastic, Splunk), and threat
  intelligence only for exact lookups of external indicators.
- Determine impact: affected hosts and accounts, data accessed, persistence, lateral movement.

## Evidence to collect
For each finding: the event identifier, timestamp, host, the field values that support it, and the source (SIEM, threat
intelligence, knowledge base). Keep a timeline ordered by event time.

## Containment (requires analyst approval)
The assistant never executes response actions on its own conclusions. It proposes actions with their justification and
risk; an analyst approves or rejects them. Irreversible actions are out of scope for automation.

## Eradication and recovery
Follow the incident-specific procedure; verify that persistence and access paths are removed and monitor for recurrence.

## False positives
Record why an alert was benign (tool, owner, change ticket) so that the rule can be tuned. Repeated benign alerts on the
same pattern should lead to a rule exception with a narrow scope.

## Closure criteria
A report states the verdict, the confidence, the supporting and contradicting evidence, the ATT&CK mapping and the
recommended actions, with references to the events and documents used.
