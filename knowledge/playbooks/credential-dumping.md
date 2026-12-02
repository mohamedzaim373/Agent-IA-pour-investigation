---
id: credential-dumping
title: Credential dumping from LSASS and preceding discovery
mitre_ids: [T1003.001, T1003, T1087.002, T1069.002, T1082, T1033, T1218.011, T1550.002]
tactics: [credential-access, discovery, lateral-movement, defense-evasion]
platforms: [Windows]
wazuh_rules: ["92900", "92031", "92032", "92033", "100220"]
nist_csf: [DE.AE-02, DE.AE-07, RS.AN-03, RS.MA-03, RS.MI-01]
---
# Credential dumping from LSASS and preceding discovery

## Scope and triggers
Use this procedure for process access to lsass.exe with memory read rights (Sysmon event 10, GrantedAccess 0x1010,
0x1410, 0x1FFFFF), MiniDump via comsvcs.dll and rundll32, procdump against lsass, or tools such as Mimikatz,
especially when preceded by discovery commands (whoami /all, net group "domain admins", nltest).

## Triage (first 15 minutes)
1. Identify the source process accessing LSASS, its path, signature and command line.
2. Check for a dump file written to disk (.dmp in Temp or Public) and its size.
3. Identify the user and whether it holds administrative privileges.

## Investigation
- Rebuild the sequence: discovery commands, privilege escalation, LSASS access, dump creation, exfiltration of the dump.
- Identify accounts whose credentials were present on the host (recent interactive and service logons).
- Look for use of the stolen credentials: new logons with explicit credentials (4648), pass-the-hash patterns (4624
  logon type 9 or NTLM from unusual hosts), lateral movement to other systems.

## Evidence to collect
Sysmon events 10 and 1 with GrantedAccess and CallTrace, the dump file hash and path, discovery command lines, logon
events of the exposed accounts.

## Containment (requires analyst approval)
Proposed actions after approval: isolate the host, reset the passwords of exposed accounts (twice for krbtgt in domain
compromise scenarios), revoke sessions and tokens.

## Eradication and recovery
Remove tools and dumps, enable Credential Guard and LSA protection (RunAsPPL), review privileged group membership,
hunt for use of the exposed credentials on other hosts.

## False positives
Endpoint protection, backup and some monitoring agents access LSASS legitimately; they are signed and run from
Program Files. Administrator-run procdump for troubleshooting must be documented.

## Closure criteria
Confirmed credential theft when an unexpected process read LSASS memory or produced a dump; scope includes every
account cached on the host.
