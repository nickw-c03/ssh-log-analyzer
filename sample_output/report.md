# SSH Log Analysis Report

**Time range:** 2026-03-03 02:14:08 to 2026-03-05 17:13:45  
**Events parsed:** 148  
**Failed logins:** 83 · **Invalid-user attempts:** 19 · **Successful logins:** 46

## Findings

| Severity | Rule | Source IP | Details | First seen | Last seen |
|---|---|---|---|---|---|
| CRITICAL | BREACH_SUSPECTED | 192.0.2.77 | Successful password login as 'deploy' after 18 failed attempts from the same IP (possible compromised account) | 2026-03-04 23:41:04 | 2026-03-04 23:43:07 |
| HIGH | BRUTE_FORCE | 203.0.113.45 | 40 failed logins within 10 min (40 failures total) | 2026-03-03 02:14:08 | 2026-03-03 02:19:51 |
| HIGH | BRUTE_FORCE | 198.51.100.23 | 11 failed logins within 10 min (12 failures total) | 2026-03-04 11:04:28 | 2026-03-04 11:14:55 |
| HIGH | PASSWORD_SPRAY | 198.51.100.23 | Tried 12 different usernames | 2026-03-04 11:04:28 | 2026-03-04 11:14:55 |
| HIGH | BRUTE_FORCE | 192.0.2.77 | 18 failed logins within 10 min (18 failures total) | 2026-03-04 23:41:04 | 2026-03-04 23:43:01 |
| HIGH | BRUTE_FORCE | 203.0.113.200 | 7 failed logins within 10 min (7 failures total) | 2026-03-05 04:50:04 | 2026-03-05 04:50:25 |
| HIGH | PASSWORD_SPRAY | 203.0.113.200 | Tried 7 different usernames | 2026-03-05 04:50:04 | 2026-03-05 04:50:25 |
| HIGH | ROOT_LOGIN | 10.0.7.10 | Direct root login via password (best practice: PermitRootLogin no) | 2026-03-05 09:12:00 | 2026-03-05 09:12:00 |
| MEDIUM | INVALID_USER_SCAN | 198.51.100.23 | 12 attempts on usernames that don't exist | 2026-03-04 11:04:28 | 2026-03-04 11:14:55 |
| MEDIUM | INVALID_USER_SCAN | 203.0.113.200 | 7 attempts on usernames that don't exist | 2026-03-05 04:50:04 | 2026-03-05 04:50:25 |
| LOW | OFF_HOURS_LOGIN | 192.0.2.77 | Login as 'deploy' at 23:43, outside 07:00-19:00 | 2026-03-04 23:43:07 | 2026-03-04 23:43:07 |
| LOW | OFF_HOURS_LOGIN | 10.0.4.52 | Login as 'alice' at 03:27, outside 07:00-19:00 | 2026-03-05 03:27:00 | 2026-03-05 03:27:00 |

## Top attacking IPs

| IP | Failed attempts |
|---|---|
| 203.0.113.45 | 40 |
| 192.0.2.77 | 18 |
| 198.51.100.23 | 12 |
| 203.0.113.200 | 7 |
| 10.0.4.52 | 3 |
