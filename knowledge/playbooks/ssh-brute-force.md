---
id: ssh-brute-force
title: SSH brute force and post-authentication activity on Linux
mitre_ids: [T1110, T1110.001, T1110.003, T1078, T1021.004, T1059.004, T1105, T1053.003, T1068]
tactics: [credential-access, initial-access, execution, persistence, privilege-escalation]
platforms: [Linux]
wazuh_rules: ["5710", "5712", "5716", "5720", "5760", "5763", "5551", "5503", "5715", "5501", "5402", "5403", "5902", "80792"]
nist_csf: [DE.AE-02, DE.AE-03, RS.AN-03, RS.MA-02, RS.MI-01, RS.MI-02, RC.RP-01]
---
# SSH brute force and post-authentication activity on Linux

## Scope and triggers
Use this procedure when Wazuh raises sshd authentication failure rules (5710 non-existent user, 5716 authentication failed,
5760 failed password), the correlated brute force rules (5712, 5720, 5763: multiple failures from the same source IP within
the rule timeframe) or PAM failures (5503, 5551). The decisive question is not whether failures happened, but whether a
successful authentication (5715 "sshd: authentication success", 5501 PAM session opened) followed from the same source
address or for a targeted account, and what that session did.

## Triage (first 15 minutes)
1. Identify the source IP, the targeted accounts (srcuser/dstuser), the agent and the time window of the failures.
2. Classify the pattern: many accounts from one source (password spraying, T1110.003), one account from one source
   (password guessing, T1110.001), one account from many sources (distributed attack).
3. Check whether the source IP is internal (administration host, vulnerability scanner, jump server) or external.
4. Search the same agent for 5715 / 5501 events from the same IP or for the targeted accounts after the first failure.
   A success after a burst of failures is a high-priority lead, not a proof of compromise.
5. Enrich the external source IP with threat intelligence (reputation, known scanner, abuse reports). Do not send internal
   addresses to external services.

## Investigation
- Rebuild the session: login time, account, source IP, authentication method (password or public key), session duration.
- List commands executed after the login: sudo events (5402 successful sudo to root, 5403 first time user executed sudo),
  auditd EXECVE records, shell history if collected, new processes started by the session's shell.
- Look for typical post-compromise actions: downloading tools (wget, curl, tftp to /tmp or /dev/shm), making files
  executable (chmod +x), cron or systemd persistence (crontab -e, /etc/cron.d, new unit files), new users or SSH keys
  (useradd 5902, changes to ~/.ssh/authorized_keys), privilege escalation attempts (pkexec, sudo misuse, kernel exploits).
- Check the host's vulnerability state (wazuh-states-vulnerabilities-*) for exploitable local privilege escalation CVEs,
  and whether those CVEs are in the CISA Known Exploited Vulnerabilities catalog.
- Correlate with other agents: the same source IP or the same account on other hosts (lateral movement over SSH, T1021.004).

## Evidence to collect
- Raw sshd and PAM log lines for the failures and the success (with full_log), the alert IDs and rule IDs.
- auditd records and process events for the session, sudo logs, file integrity monitoring events on /etc/passwd,
  /etc/shadow, /etc/sudoers, ~/.ssh/ and cron directories.
- Hashes of any downloaded file, the download URL and the remote host.

## Containment (requires analyst approval)
Containment actions are proposed by the assistant and executed only after analyst approval:
block the source IP at the perimeter or with an active response, disable or lock the compromised account,
kill the attacker's sessions, isolate the host if post-authentication execution is confirmed.

## Eradication and recovery
Remove persistence (cron entries, unit files, unauthorized SSH keys, rogue accounts), delete dropped tools after
collecting them, rotate the credentials of the compromised account and of any secret readable by it, patch the
exploited vulnerability, enforce key-based authentication and disable password authentication for SSH,
restrict SSH exposure (VPN, allow-list) and confirm normal operation before closing.

## False positives
Administrators mistyping passwords, automation with expired credentials, monitoring probes and authorized vulnerability
scans can generate failures. A success from a known administration host for an expected account, with expected commands,
is usually benign. Document the justification when closing as a false positive.

## Closure criteria
The incident can be closed as compromise ruled out when no success followed the failures, or when every successful
session is attributed to a legitimate user and activity. It is a confirmed compromise when a success from the attacking
source is followed by actions the account owner did not perform.
