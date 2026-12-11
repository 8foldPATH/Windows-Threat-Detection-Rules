# Windows Threat Detection Library

Sigma detection rules for Windows attacker techniques, each mapped to MITRE ATT&CK, documented, and tested against telemetry from a lab VM.

> **Status: in progress.** All 15 detections are validated: [WTD-001](detections/execution/WTD-001_encoded-powershell/) (encoded PowerShell command), [WTD-002](detections/execution/WTD-002_powershell-download-cradle/) (PowerShell download cradle), [WTD-003](detections/execution/WTD-003_cmd-discovery-chain/) (cmd.exe discovery command chain), [WTD-004](detections/execution/WTD-004_suspicious-parent-child/) (Office application or script host starts a shell; Office parents simulated), [WTD-005](detections/persistence/WTD-005_scheduled-task-creation/) (suspicious scheduled task creation), [WTD-006](detections/persistence/WTD-006_service-creation/) (suspicious service installation), [WTD-007](detections/persistence/WTD-007_run-key-modification/) (Run key persistence), [WTD-008](detections/persistence/WTD-008_startup-folder/) (Startup folder persistence), [WTD-009](detections/credential-access/WTD-009_lsass-access/) (LSASS memory access; lab stand-in plus a public dataset of real Mimikatz), [WTD-010](detections/credential-access/WTD-010_credential-dumping/) (LSASS dump command lines; harmless lab targets plus a public dataset of a real dump), [WTD-011](detections/credential-access/WTD-011_sam-hive-dump/) (SAM/SECURITY registry hive saved; lab stand-in plus a public dataset of a real dump), [WTD-012](detections/privilege-escalation/WTD-012_local-account-creation/) (local user account created), [WTD-013](detections/privilege-escalation/WTD-013_privileged-group-add/) (member added to a privileged local group), [WTD-014](detections/defence-impairment/WTD-014_defender-config-change/) (Defender exclusion added or protection disabled; exclusions lab-validated, disables checked on synthetic events only, by design) and [WTD-015](detections/lateral-movement/WTD-015_remote-logon/) (remote logon by RDP or NTLM network logon; tested with a second VM). Now under way: a 24-hour false-positive baseline of all 15 rules on the lab VM, then an ATT&CK coverage matrix and the `v1.0.0` release. Every pull request runs `sigma check` and automated true/false-positive tests in CI. How the project is being built: [docs/development-log.md](docs/development-log.md).

## Layout

- `detections/` – one folder per detection: Sigma rule, documentation, test events
- `lab/` – how the lab VM is built and configured (Azure, Sysmon, audit policy, simulations)
- `evidence/` – results of validation runs against lab telemetry
- `tests/` – automated tests run in CI
- `scripts/` – helper scripts
- `docs/` – architecture, telemetry requirements, testing methodology
