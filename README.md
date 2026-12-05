# SSH Log Analyzer

A Python command-line tool that scans Linux SSH authentication logs (`/var/log/auth.log` or `/var/log/secure`) and flags brute-force attacks, password spraying, account scanning and suspicious successful logins. This is the same kind of first-pass triage a SOC analyst does when reviewing a server's login activity.

It uses only the Python standard library, so there's nothing to install.

## What it detects

| Rule | Severity | What it means | MITRE ATT&CK |
|---|---|---|---|
| `BREACH_SUSPECTED` | Critical | An IP fails repeatedly, then **succeeds**, so the account may be compromised | [T1110](https://attack.mitre.org/techniques/T1110/) → [T1078](https://attack.mitre.org/techniques/T1078/) |
| `BRUTE_FORCE` | High | Many failed logins from one IP inside a sliding time window | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing |
| `PASSWORD_SPRAY` | High | One IP trying many different usernames | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Password Spraying |
| `ROOT_LOGIN` | High | A successful direct login as `root`, which should normally be disabled | [T1078.003](https://attack.mitre.org/techniques/T1078/003/) Local Accounts |
| `INVALID_USER_SCAN` | Medium | Attempts on usernames that don't exist on the server (account probing) | [T1110](https://attack.mitre.org/techniques/T1110/) |
| `OFF_HOURS_LOGIN` | Low | A successful login outside business hours, worth a second look | |

All thresholds can be changed from the command line.

## Example output

Run against the included sample log, which has five attacks hidden in three days of normal employee logins:

```
==============================================================================
SSH LOG ANALYSIS REPORT
==============================================================================
Time range:            2026-03-03 02:14:08  ->  2026-03-05 17:13:45
Events parsed:         148  (70 other lines skipped)
Failed logins:         83
Invalid-user attempts: 19
Successful logins:     46
Unique source IPs:     8

Top attacking IPs:
  203.0.113.45          40 failed attempts
  192.0.2.77            18 failed attempts
  198.51.100.23         12 failed attempts
  203.0.113.200          7 failed attempts
  10.0.4.52              3 failed attempts

FINDINGS: 12  CRITICAL=1  HIGH=7  MEDIUM=2  LOW=2
==============================================================================
[CRITICAL] BREACH_SUSPECTED   192.0.2.77       Successful password login as 'deploy' after 18 failed attempts from the same IP (possible compromised account)
[HIGH    ] BRUTE_FORCE        203.0.113.45     40 failed logins within 10 min (40 failures total)
[HIGH    ] PASSWORD_SPRAY     198.51.100.23    Tried 12 different usernames
[HIGH    ] ROOT_LOGIN         10.0.7.10        Direct root login via password (best practice: PermitRootLogin no)
[MEDIUM  ] INVALID_USER_SCAN  203.0.113.200    7 attempts on usernames that don't exist
[LOW     ] OFF_HOURS_LOGIN    10.0.4.52        Login as 'alice' at 03:27, outside 07:00-19:00
...
```

The full output is in [`sample_output/`](sample_output/): a [Markdown report](sample_output/report.md) and a [CSV of findings](sample_output/findings.csv).

## Usage

```bash
# Analyze the included sample log
python log_analyzer.py sample_logs/auth.log --year 2026

# Analyze a real server log and save the results
python log_analyzer.py /var/log/auth.log --json findings.json --csv findings.csv --markdown report.md

# Make it stricter: 3 failures within 5 minutes counts as an attack
python log_analyzer.py auth.log --threshold 3 --window 5
```

| Option | Default | Purpose |
|---|---|---|
| `--year` | current year | Syslog lines don't include a year, so set it for older logs |
| `--threshold` | 5 | Failed attempts that count as an attack |
| `--window` | 10 | Brute-force time window, in minutes |
| `--spray-users` | 5 | Distinct usernames from one IP that count as spraying |
| `--json` / `--csv` / `--markdown` | | Export findings |

**Exit code:** `1` if any High or Critical findings exist, otherwise `0`. That makes it easy to use in a cron job or script that sends an alert.

## How it works

1. **Parse:** regular expressions pull the timestamp, username, source IP and result out of each OpenSSH log line (`Failed password`, `Invalid user`, `Accepted publickey/password`). Unrelated lines are skipped.
2. **Group:** events are grouped by source IP.
3. **Detect:** each rule checks the groups. Brute force uses a **two-pointer sliding window**, so it finds the busiest 10-minute burst instead of just counting the total. That way 40 attempts in 6 minutes gets flagged, but 6 typos spread across a day doesn't.
4. **Report:** findings are sorted by severity and printed, with optional JSON, CSV or Markdown export.

## Test data and tests

`generate_sample_logs.py` builds a realistic synthetic log with normal logins (including occasional mistyped passwords) plus five planted attack scenarios. All IP addresses come from reserved documentation ranges (RFC 5737) and private networks, so none of them are real hosts.

```bash
python generate_sample_logs.py      # recreate sample_logs/auth.log
python -m unittest -v               # 12 unit tests for parsing and detection rules
```

The tests cover each rule, plus checks that normal activity (a single typo followed by a successful login, or slow failures spread over hours) doesn't trigger false alarms.

## Files

| File | Purpose |
|---|---|
| `log_analyzer.py` | The analyzer (parsing, detection rules, reports) |
| `generate_sample_logs.py` | Synthetic log generator with planted attacks |
| `test_log_analyzer.py` | Unit tests |
| `sample_logs/auth.log` | Example log (218 lines) |
| `sample_output/` | Example Markdown report and CSV findings |

## Possible next steps
- GeoIP lookup for attacking IPs
- Watch mode that tails the log live and alerts in real time
- Automatically generate `iptables` / `fail2ban` block rules for flagged IPs
- Windows Security Event Log support (Event IDs 4625 / 4624)

## Tech
Python 3 · regular expressions · `argparse` · `dataclasses` · `unittest` · Linux syslog / OpenSSH logs · MITRE ATT&CK
