---
id: malicious-powershell
title: Encoded or obfuscated PowerShell, download cradle and command and control
mitre_ids: [T1059.001, T1027, T1027.010, T1105, T1071.001, T1140, T1204.002, T1566.001]
tactics: [execution, defense-evasion, command-and-control, initial-access]
platforms: [Windows]
wazuh_rules: ["91809", "91816", "91837", "92057", "92213", "100200"]
nist_csf: [DE.AE-02, DE.AE-03, RS.AN-03, RS.MI-01]
---
# Encoded or obfuscated PowerShell, download cradle and command and control

## Scope and triggers
Use this procedure for alerts on PowerShell launched with -EncodedCommand / -enc, hidden windows (-w hidden), execution
policy bypass, download cradles (Net.WebClient DownloadString, Invoke-WebRequest, IEX), or PowerShell spawned by Office
applications, script hosts (wscript, cscript, mshta) or unusual parents.

## Triage (first 15 minutes)
1. Decode the Base64 (UTF-16LE) command line and read what it does: download, execution in memory, persistence, discovery.
2. Identify the parent process chain (Sysmon event 1 ParentImage, ParentCommandLine) and the user.
3. Extract observables: URLs, domains, IP addresses, file paths, hashes of dropped files.
4. Check whether the same command line is seen on other hosts (software deployment tools produce identical commands
   on many hosts at the same time; an attack usually starts on one host).

## Investigation
- Rebuild the process tree around the alert: parent, children, and network connections (Sysmon event 3) made by the
  PowerShell process. A connection to the domain found in the decoded command confirms the download stage.
- Look for files written by the process (Sysmon event 11), especially executables or scripts in user-writable folders
  (AppData, Temp, Public), and for their later execution.
- Look for follow-on behaviour: persistence (Run keys, scheduled tasks, services), discovery commands (whoami, net user,
  nltest), credential access (LSASS access), lateral movement.
- Enrich domains, IPs and hashes with threat intelligence and MISP. Treat reputation as a lead, not as proof.
- Review PowerShell script block logging (event 4104) if collected: it shows the de-obfuscated script.

## Evidence to collect
Full command lines (encoded and decoded), process GUIDs, parent chain, network connections with destination and port,
written files with hashes, DNS queries, script block logs.

## Containment (requires analyst approval)
Proposed actions, executed only after approval: isolate the host, block the C2 domain and IP at the proxy and firewall,
quarantine dropped files, disable the user's sessions if the account is suspected to be compromised.

## Eradication and recovery
Remove persistence and dropped payloads, reset credentials used on the host, reimage the host when an implant ran with
administrative rights, enable constrained language mode, AMSI and script block logging, and restrict PowerShell for
standard users where possible.

## False positives
Configuration management and inventory tools (SCCM, Intune, monitoring agents) legitimately run encoded PowerShell,
usually as SYSTEM, signed, with a known parent (CcmExec.exe), identical on many hosts, and without contact to unknown
internet domains. Confirm the parent, the signer and the decoded content before closing.

## Closure criteria
Malicious when the decoded command downloads or executes code from an untrusted source, or when network, file or
persistence evidence shows a payload ran. Benign when the parent, signer, content and destinations match an approved tool.
