# NemesIIS & IIS2Bleed Triage

A read-only PowerShell triage script for Microsoft IIS servers. It answers two questions:

1. **NemesIIS (CVE-2026-142748):** did attacker code run through the ASP.NET compile cache, and what did it do?
2. **IIS2Bleed (CVE-2026-145705):** is http.sys exposed to the HTTP/2 and HTTP/3 multi-range over-read, and was web.config leaked through it?

It runs on a live host or against a mounted disk image and writes nothing outside its own output folder. Its exit code tells your automation what it found.

## Run it

```powershell
# Live host, elevated
.\Invoke-NemesIISCheck.ps1

# Always collect evidence into a zip with a SHA-256 manifest
.\Invoke-NemesIISCheck.ps1 -Collect Always

# Mounted image (system volume mounted at E:)
.\Invoke-NemesIISCheck.ps1 -OfflineRoot E:\

# One line per host, for fleet runs
.\Invoke-NemesIISCheck.ps1 -Quiet
```

Requires Windows PowerShell 3.0 or later. Run elevated on a live host; a non-elevated run reports `INCOMPLETE`.

## Parameters

| Parameter | Default | Purpose |
|---|---|---|
| `-OfflineRoot` | (live) | Root of a mounted image to examine instead of the running host |
| `-OfflineSystemDrive` | `C` | Drive letter the image used as its system drive |
| `-OfflineDriveMap` | | Hashtable mapping the image's other drive letters to mount points |
| `-Since` | `2026-12-08` | Start of the review window |
| `-OutputDir` | `%ProgramData%\NemesIIS-Triage` (live), `.\NemesIIS-Triage` (offline) | Parent folder for the run's private output folder |
| `-Collect` | `Auto` | `Auto` collects only when evidence is found; `Always` or `Never` |
| `-MaxEvidenceMB` | `4096` | Cap on collected evidence |
| `-Label` | | Free-text label stamped into the report |
| `-SkipHunt` | | Skip the persistence and post-exploitation hunt |
| `-SkipEventLogs` | | Skip event log queries |
| `-Quiet` | | Print one summary line only |

## Exit codes

| Code | Verdict |
|---|---|
| 0 | No evidence of exploitation |
| 1 | Exploitation attempted; no sign it ran |
| 2 | Exploited, possibly exploited, or suspicious |
| 3 | Incomplete (run elevated, or a required source could not be read) |

## What it examines

- ASP.NET Temporary Files compile cache and orphaned `App_Web_*.dll` payloads, with payload decoding
- IIS and HTTP.sys logs, including `.zip` and `.gz` archives
- System.Web builds on disk and loaded in `w3wp.exe`
- http.sys build against the fixing updates, HTTP/2 and HTTP/3 registry settings, 8.3 short-name exposure of each site's web.config, explicit `machineKey`, and request-filtering rules
- Web roots, drop folders, scheduled tasks, Run keys, IIS native modules and new `bin` DLLs
- Security, Sysmon, PowerShell, Application and System event logs, including ViewState verification failures and http.sys bugchecks

## Safety

- It only reads. It does not change IIS, the registry, services or files outside its output folder.
- The output folder is created per run and restricted to Administrators, SYSTEM and the running user.
- It runs at below-normal priority.
- It does not follow junctions or symlinks, and it refuses paths outside an offline image.
- XML is parsed with DTD processing disabled.

## Detection rules

`rules/` contains Sigma, KQL, SPL and Suricata rules for both CVEs. See [`rules/README.md`](rules/README.md).

## White paper

*NemesIIS and IIS2Bleed: exploitation, forensics and detection from five investigations*, by Tyler Jones, is published with this repository. Read it on the project site under `whitepaper/`, or read the source at [`docs/whitepaper/NemesIIS-IIS2Bleed-whitepaper.md`](docs/whitepaper/NemesIIS-IIS2Bleed-whitepaper.md). The paper is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), which is separate from the Apache 2.0 license that covers the script and rules.

## License

Apache License 2.0. Copyright 2026 Tyler L. Jones (Jones Unlimited). See [LICENSE](LICENSE) and [NOTICE](NOTICE). Keep the attribution; revisions are welcome.

## Sample capture

`samples/iis2bleed-reconstruction.pcap` is a cleartext HTTP/2 capture of the request sequence the script looks for in IIS logs: a request for the 8.3 short name `WEB~1.CON`, then a request with two overlapping open-ended ranges answered with a 206. It was generated with `samples/build_iis2bleed_reconstruction.py` and decodes cleanly in Wireshark and TShark 4.2. Addresses are documentation ranges, and the response body is an ordinary sample page, so the capture contains no leaked data.
