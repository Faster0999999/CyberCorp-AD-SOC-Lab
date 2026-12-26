# CyberCorp: Active Directory and SOC Lab

A personal home lab that reproduces the Active Directory of a small company, secures it, runs simulated attacks against it and investigates them from Windows logs.

**Built and documented by Walid Toufiq**

> All incidents were simulated on purpose inside an isolated host-only network.

## Highlights

- 2 Domain Controllers, 1 file server, 1 workstation, 8 test users
- AGDLP access model with SMB and NTFS permissions
- 6 SOC scenarios, each investigated with Windows event evidence
- PowerShell password spraying detection, scheduled every hour
- Hardening: named admin account, Protected Users, AES-256 for a service account

## Architecture

```mermaid
flowchart LR
    subgraph VMnet1["VMnet1 host-only: 192.168.10.0/24 (cybercorp.test)"]
        DC1["DC1 .10<br/>AD DS, DNS, PDC Emulator"]
        DC2["DC2 .11<br/>AD DS, DNS"]
        SRV1["SRV1 .20<br/>File server"]
        CL["CLIENT01 .100<br/>Workstation"]
    end
    DC1 <-->|replication| DC2
    CL -->|logon| DC1
    CL -->|SMB| SRV1
```

## Access model (AGDLP)

```mermaid
flowchart LR
    A[Accounts] --> G["Global group<br/>GG_IT_Users"] --> DL["Domain Local group<br/>DL_IT_..."] --> P["Permission<br/>IT share"]
```

Tested: `y.amrani` (IT) could create a file in the IT share and was denied on the HR share.

## SOC investigations

| # | Scenario | Key events | Outcome | MITRE ATT&CK |
|---|----------|-----------|---------|--------------|
| 1 | Account lockout | 4771, 4740, 4767 | Account unlocked | T1110.001 |
| 2 | Security group change | 4728, 4729 | Change traced and reverted | T1098.007 |
| 3 | Unauthorized file access | 4656, 4624 | Blocked, traced to CLIENT01 | T1039 (attempt) |
| 4 | Password spraying | 4771 (0x18) | Detected by script | T1110.003 |
| 5 | Backdoor domain admin | 4720, 4728 | Account removed | T1136.002, T1098.007 |
| 6 | Kerberoasting (ticket request only) | 4769 | RC4 replaced by AES-256 | T1558.003 |

Method used for every scenario: **Simulate → Detect → Investigate → Respond → Verify**

## Password spraying detection

Raises an alert when one source address fails on three or more accounts within an hour.

```powershell
$e = Get-EventLog Security -InstanceId 4771 -After (Get-Date).AddHours(-1) -Before (Get-Date)
$e | ?{$_.ReplacementStrings[4] -eq "0x18"} | group {$_.ReplacementStrings[6]} | %{
 $u = @($_.Group | %{$_.ReplacementStrings[0]} | sort -Unique)
 if ($u.Count -ge 3) { "alert spray from " + $_.Name + " : " + $u }
}
```

Alert produced in the lab:

```text
alert spray from ::ffff:192.168.10.100 : a.bennani l.alaoui o.idrissi s.alami
```

## Troubleshooting highlights

| Problem | Cause | Fix |
|---------|-------|-----|
| Event times 9 hours off | Wrong time zone and clock on DC1 | Corrected time zone and clock |
| Replication error 8524 | DNS probably not ready at boot | Replicated the failing partition again |
| No 4656 events | Handle Manipulation auditing off | Enabled it and repeated the test |

**Main lesson:** correct time is a security control.

## Limits

All incidents are simulations. There is no central SIEM, LAPS is not in place, and signing in with the new admin account was not tested.

## Version 2 (coming soon)

![CyberCorp Version 2 plan](preview.webp)

- [ ] Sysmon and Wazuh SIEM with central logs
- [ ] LAPS
- [ ] DNS and time source improvements on the Domain Controllers
