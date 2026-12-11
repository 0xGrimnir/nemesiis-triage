# Detection rules: NemesIIS (CVE-2026-142748) and IIS2Bleed (CVE-2026-145705)

Companion rules for the triage script. The script answers "was this server hit, and what did the attacker get?" These rules catch it as it happens.

| Folder | Format | Validation |
|---|---|---|
| `sigma/` | Sigma (11 rules, 2 correlations) | Parsed by pySigma 2.4; passes the core validators; converts to Splunk |
| `kql/` | Microsoft Sentinel / Defender Advanced Hunting | Hand-written; check table names in your workspace |
| `spl/` | Splunk (Splunk Add-on for Microsoft IIS, `ms:iis:auto`) | Hand-written; set the index locally |
| `suricata/` | Suricata 7 (SIDs 1942701–1942705, 1945701–1945703) | `suricata -T` clean; each rule fired once on a test capture, benign controls silent |

## What each rule covers

| Rule | Signal | Level |
|---|---|---|
| NemesIIS exploit request | WinSxS `aspnet_webadmin` target, `/.../` traversal, VB directive injection, Unicode quote breakout | high |
| NemesIIS output read-back | 200 for `o_xxxxxx.txt` or `nmx_xxxxxxxx.txt` | high |
| IIS worker suspicious child | `w3wp.exe` starting a shell or recon binary (works through TLS) | high |
| IIS2Bleed short name then 206 | `~n.CON` request, then a 206 to the same client within 5 minutes | high |
| IIS2Bleed 206 with Win32 998 | 206 logged with ERROR_NOACCESS | high |
| IIS2Bleed bugcheck | WER 1001 with bugcheck 0x3B or 0x12E | medium |
| ViewState failure burst | 10+ ASP.NET 1316 events on one host in 10 minutes | medium |
| IIS module installed with appcmd | `appcmd install module` / `add module` | medium |

## Prerequisites

- **IIS logging:** the default W3C fields plus `sc-win32-status` and `sc-substatus`. To see the IIS2Bleed request shape, add a custom field named `Range` (Source type: Request Header, Source: Range). IIS does not log it by default.
- **Process creation:** Sysmon event 1, or Security 4688 with command-line auditing.
- **Network:** IIS2Bleed only runs over HTTP/2 and HTTP/3, so Suricata must see decrypted traffic (TLS-terminating proxy or load balancer).

## Reading a match

- A NemesIIS request match is an attempt, not proof of execution. Code can run before a 404 or 500.
- A 206 after a short-name probe means bytes came back; which bytes needs separate evidence. Treat web.config secrets as leaked.
- A forged ViewState made with the right key leaves no 1316. A burst of failures is a signal; silence is not a clean bill.

## License

Apache License 2.0. Copyright 2026 Tyler L. Jones / Jones Unlimited. Keep the attribution; revisions are welcome.
