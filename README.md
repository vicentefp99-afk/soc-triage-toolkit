# soc-triage-toolkit

Command-line tools for the first hours of an incident, when an analyst has exported logs and
needs answers before the SIEM query is even written:

| Command | What it does |
| --- | --- |
| `soc-triage hunt` | Runs Sigma rules over exported Sysmon / Windows Security / System events and rebuilds the attack chain with its ATT&CK techniques |
| `soc-triage ioc` | Extracts IPs, domains, URLs, e-mail addresses, hashes and CVEs from any text, refangs `hxxp` / `[.]`, removes duplicates and internal ranges |
| `soc-triage authlog` | Finds SSH brute force and, more importantly, a successful login from an IP that was failing before |
| `soc-triage timeline` | Builds a timeline of key Windows events (logons, new accounts, group changes, services, log clearing) and flags attacker actions |

> **ES:** Herramientas de línea de comandos para las primeras horas de un incidente: búsqueda de
> amenazas con reglas Sigma sobre logs exportados, extracción de indicadores de compromiso,
> detección de fuerza bruta SSH y línea temporal de eventos de Windows.

## Install

```bash
pip install -e ".[dev]"
pytest -v
```

## Examples (with the synthetic samples in `samples/`)

### Hunting with Sigma

The bundled rules come from the [detection-rules](https://github.com/vicentefp99-afk/detection-rules)
repository; `--rules <folder>` points the hunt at any other Sigma rule set.

```text
$ soc-triage hunt samples/endpoint_events.jsonl
**9 detections** in 12 events (14 rules)

| Time | Host | Level | Detection | ATT&CK |
| 2026-11-30T10:14:03Z | FIN-LT-042 | high | Office Application Spawns a Shell or Script Host | T1566.001, T1204.002 |
| 2026-11-30T10:14:03Z | FIN-LT-042 | medium | PowerShell Launched With an Encoded Command | T1059.001, T1027 |
| 2026-11-30T10:14:41Z | FIN-LT-042 | high | File Download With certutil.exe | T1105 |
| 2026-11-30T10:15:10Z | FIN-LT-042 | medium | Scheduled Task Created With a Suspicious Action | T1053.005 |
| 2026-11-30T10:21:37Z | FIN-LT-042 | high | LSASS Memory Dump via comsvcs.dll or ProcDump | T1003.001 |
| 2026-11-30T10:40:02Z | DC01 | high | Kerberoasting - Service Ticket Requested With RC4 Encryption | T1558.003 |
| 2026-11-30T11:02:55Z | DC01 | critical | DCSync - Directory Replication Requested by a Non-DC Account | T1003.006 |
| 2026-11-30T11:30:12Z | FS01 | high | Microsoft Defender Protection Disabled or Excluded via PowerShell | T1562.001 |
| 2026-11-30T11:31:40Z | FS01 | high | Shadow Copies or Backup Catalog Deleted | T1490 |
```

Read top to bottom, the detections are one intrusion: a macro document runs encoded PowerShell,
downloads a payload, persists, dumps LSASS, Kerberoasts a service account, uses it for DCSync and
prepares ransomware on the file server. The three benign events in the sample (signed maintenance
script, AES ticket for a machine account, replication by a real domain controller) do not fire.

Security-log field names are mapped to Sysmon names (`NewProcessName` → `Image`), and each rule is
only evaluated against the log source it was written for.

### IoC extraction

```text
$ soc-triage ioc samples/phishing_report.txt
email   billing@paypa1-secure.com
domain  paypa1-secure.com
url     https://paypa1-secure.com/login/verify.php?id=8812
url     http://198.51.100.23/f/factura_0412.zip
sha256  5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8
md5     098f6bcd4621d373cade4e832627b4f6
domain  update-cdn.top
ipv4    203.0.113.77
cve     CVE-2023-36884
```

`--defang` prints the same list safe to paste in a ticket, `--format csv|json` feeds a SIEM
lookup or a firewall blocklist. Internal ranges (10/8, 192.168/16…) are dropped unless `--private`.

### SSH brute force

```text
$ soc-triage authlog samples/auth.log
10 sshd events parsed, 2 findings
[CRITICAL] success_after_failures 203.0.113.45  2026-11-30 09:01:44 -> 2026-11-30 09:02:03  login accepted for 'ana' after 2 failures  users=ana
[HIGH] brute_force 198.51.100.66  2026-11-30 03:12:01 -> 2026-11-30 03:12:16  6 failures within 300s (total 6)  users=admin,oracle,root,test
```

The exit code is `1` when there are findings, so the command can gate a script or a cron job.

### Windows timeline

```text
$ soc-triage timeline samples/security_events.jsonl --only-suspicious
| Time | Host | ID | Event | Detail |
| --- | --- | --- | --- | --- |
| 2026-11-30T09:02:10Z | FS01 | 4624 | **⚠** successful logon | user=ana type=remote desktop src=203.0.113.45 |
| 2026-11-30T09:04:02Z | FS01 | 4720 | **⚠** user account created | account=svc_backup2 by=ana |
| 2026-11-30T09:04:09Z | FS01 | 4732 | **⚠** member added to a local security group | member=svc_backup2 group=Administrators |
| 2026-11-30T09:06:40Z | FS01 | 7045 | **⚠** service installed | service=WinUpdSvc path=C:\Users\Public\wus.exe |
| 2026-11-30T09:10:55Z | FS01 | 1102 | **⚠** security audit log cleared | by=svc_backup2 |
```

Read together, the auth.log and timeline samples tell one story: an SSH password is guessed, the same IP logs in
over RDP, creates an account, makes it an administrator, installs a service from a public folder
and clears the log. That is the chain an analyst has to reconstruct and escalate.

## Exporting events on Windows

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; StartTime=(Get-Date).AddDays(-1)} |
  Select-Object TimeCreated, Id, MachineName, @{n='EventData';e={$_.Properties.Value}} |
  ForEach-Object { $_ | ConvertTo-Json -Compress } > security.jsonl
```

## Design notes

- One dependency (PyYAML, for the rules), so it runs on a jump host or an analyst VM.
- Every detector has tests with true and false positives (`tests/`, 21 tests in CI).
- Sample data uses documentation IP ranges (RFC 5737) and invented names.

## Author

Vicente Fernández Pérez — CompTIA Security+ · Diploma de Experto en Ingeniería Inversa e
Inteligencia Malware (Universidad de Málaga).

Personal project, built on my own during 2026 alongside my training and published here in
December 2026 together with the rest of my portfolio.
