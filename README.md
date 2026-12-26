# Detection rules

Sigma, Suricata and Splunk detections by Fares Adel, SOC analyst and DFIR. Each Sigma rule is tested against events it must catch and normal events it must ignore.

## Sigma

| Rule | Finds | ATT&CK | Level |
| --- | --- | --- | --- |
| [PowerShell encoded command](sigma/win_powershell_encoded_command.yml) | A script hidden in Base64 | T1059.001 | medium |
| [Office starts a shell](sigma/win_office_starts_shell.yml) | A malicious document running commands | T1204.002 | high |
| [Shadow copies deleted](sigma/win_shadow_copies_deleted.yml) | Ransomware getting ready to encrypt | T1490 | high |
| [LSASS dump with comsvcs.dll](sigma/win_lsass_dump_comsvcs.yml) | Passwords copied from memory | T1003.001 | high |
| [Task from a user folder](sigma/win_task_from_user_folder.yml) | A program that comes back after restart | T1053.005 | medium |
| [Security log cleared](sigma/win_security_log_cleared.yml) | Evidence being removed | T1070.001 | high |
| [Failed sign-in burst](sigma/win_failed_sign_in_burst.yml) | 20 failures from one address in 5 minutes | T1110 | high |
| [Web server starts a shell](sigma/lin_web_server_starts_shell.yml) | A web shell or command injection on Linux | T1505.003 | medium |

## Suricata and Splunk

- [suricata/local.rules](suricata/local.rules): SSH connection burst, and a Windows program downloaded over plain HTTP
- [splunk/sign_in_hunting.spl](splunk/sign_in_hunting.spl): password guessing, password spraying, and a success after many failures

## Use them

```bash
pip install -r requirements.txt
sigma convert -t splunk --without-pipeline sigma/win_office_starts_shell.yml
pytest -q
```

## Before you turn one on

All rules are marked `experimental`. The tests use small sample events, not production traffic, so run each rule over your own logs first and add the exceptions your network needs. The process rules need Sysmon event 1, or Windows event 4688 with the command line turned on.

More on how I write quiet rules: [faresadel.me](https://www.faresadel.me/)
