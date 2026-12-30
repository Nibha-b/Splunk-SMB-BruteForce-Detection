# SMB Brute-Force Detection with Splunk (Home Lab)

## Lab setup
| Role | System | IP |
|---|---|---|
| SIEM | Splunk Enterprise (Free licence) on Windows host | 192.168.56.2 |
| Target | Windows 10 VM with Universal Forwarder | 192.168.56.102 |
| Attacker | Kali Linux VM | 192.168.56.103 |

All systems are my own lab machines on a VirtualBox host-only network.

## Incident report

**Date:** 30 December 2026
**Type:** Password brute force over SMB (port 445)
**MITRE ATT&CK:** T1110.001 (Password Guessing)
**Severity:** High, because a successful login followed repeated failures
**Source:** 192.168.56.103
**Target:** DESKTOP-TKUVCPL (192.168.56.102), account `soctest`

### Timeline (Splunk time)
| Time | Event ID | Activity |
|---|---|---|
| 12:18:39 | 4625 | 6 failed logins within 1 second |
| TIME_OF_SUCCESS | 4624 | Successful login from the same IP |

### Detection search
```
index=main source="WinEventLog:Security" soctest (EventCode=4625 OR EventCode=4624)
| rex "源网络地址\D*(?<src_ip>\d+\.\d+\.\d+\.\d+)"
| search src_ip=192.168.56.103
| sort _time
| table _time EventCode src_ip
```
The `rex` line reads "Source Network Address" from a Chinese-language Windows log.

### Analysis
Six failures in under a second point to an automated attempt rather than a user mistyping. The later success from the same source means the account should be treated as compromised.

### Recommended actions
1. Disable the account or reset its password.
2. Block or isolate the source IP.
3. Check what the account did after logging in.
4. Set an account lockout policy and use strong passwords.
5. Allow SMB only from trusted systems.

## What I learned
- Forwarding Windows Security logs to Splunk
- Investigating Event IDs 4625 and 4624
- Troubleshooting firewall, installer and network adapter problems
