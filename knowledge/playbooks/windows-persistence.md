---
id: windows-persistence
title: Windows persistence through Run keys, scheduled tasks and services
mitre_ids: [T1547.001, T1053.005, T1543.003, T1112, T1218]
tactics: [persistence, privilege-escalation, execution]
platforms: [Windows]
wazuh_rules: ["92300", "92302", "92154", "60228", "92307", "100210"]
nist_csf: [DE.AE-02, RS.AN-03, RS.MI-02]
---
# Windows persistence through Run keys, scheduled tasks and services

## Scope and triggers
Use this procedure for registry value creation under CurrentVersion\Run or RunOnce (Sysmon event 13), scheduled task
creation (schtasks.exe /create, event 4698), new services (event 7045, sc.exe create, registry evidence rule 92307) pointing to user-writable paths.

## Triage (first 15 minutes)
1. Read the persisted command: the registry value data, the task action or the service binary path.
2. Check the target binary: path (AppData, Temp, ProgramData are suspicious), signature, hash, creation time.
3. Identify the process that created the persistence and its parent chain.

## Investigation
- Find how the binary arrived: download events, mail attachment, PowerShell or script host activity shortly before.
- Check whether the persisted binary already ran (Sysmon event 1 at logon or task trigger) and what it connected to.
- Search other hosts for the same value name, task name or hash.
- Map each element to ATT&CK: Run key (T1547.001), scheduled task (T1053.005), service (T1543.003).

## Evidence to collect
Registry key, value name and data; task XML; service configuration; binary hash and path; creating process chain;
timestamps.

## Containment (requires analyst approval)
Proposed actions after approval: isolate the host if the binary is malicious, block its hash, disable the task or service.

## Eradication and recovery
Delete the persistence entries and the payload after collection, look for secondary persistence, reset credentials if the
payload had access to them, and monitor the host for re-creation.

## False positives
Software updaters (browsers, collaboration tools) create Run keys and tasks from signed binaries in Program Files or
the user's AppData with consistent names. Validate signer and vendor before closing.

## Closure criteria
Malicious when the persisted binary is unsigned or unknown and linked to suspicious delivery or network activity.
