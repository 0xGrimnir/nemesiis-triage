#Requires -Version 3.0
[CmdletBinding()]
param(
    [string]$OfflineRoot,
    [string]$OfflineSystemDrive = 'C',
    [hashtable]$OfflineDriveMap,
    [datetime]$Since = '2026-12-08',
    [string]$OutputDir,
    [ValidateSet('Auto', 'Always', 'Never')][string]$Collect = 'Auto',
    [int]$MaxEvidenceMB = 4096,
    [string]$Label,
    [switch]$SkipHunt,
    [switch]$SkipEventLogs,
    [switch]$Quiet
)

$ErrorActionPreference = 'Continue'
$ToolName = 'Invoke-NemesIISCheck'
$ToolVersion = '1.2.0'
$IocVersion = '2026-12-10'

trap {
    $errLine = 0; try { $errLine = $_.InvocationInfo.ScriptLineNumber } catch { }
    Write-Output ("RESULT: INCOMPLETE - internal error at line {0}: {1}" -f $errLine, $_.Exception.Message)
    Write-Output ("NEMESIIS|{0}|INCOMPLETE|exit=3|error=internal error at line {1}" -f $env:COMPUTERNAME, $errLine)
    exit 3
}
function PJ([string]$Base, [string]$Child) {
    if (-not $Base) { return $null }
    if (-not $Child) { return $Base }
    return ($Base.TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar + $Child.TrimStart('\', '/'))
}
function TP([string]$Path) {
    if (-not $Path) { return $false }
    try { return [bool](Test-Path -LiteralPath $Path -ErrorAction Stop) } catch { return $false }
}
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    Write-Output "RESULT: INCOMPLETE - PowerShell is in $($ExecutionContext.SessionState.LanguageMode) mode (AppLocker or WDAC policy). Run a signed, allowlisted copy, or run offline against a snapshot."
    exit 3
}
$Wow64 = [bool]$env:PROCESSOR_ARCHITEW6432
if ($Wow64 -and -not $OfflineRoot -and $PSCommandPath) {
    $ps64 = PJ $env:windir 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    if (TP $ps64) {
        $relaunch = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
        foreach ($k in $PSBoundParameters.Keys) {
            $pv = $PSBoundParameters[$k]
            if ($pv -is [switch]) { if ($pv) { $relaunch += "-$k" } }
            elseif ($pv -is [datetime]) { $relaunch += "-$k"; $relaunch += $pv.ToString('o', [Globalization.CultureInfo]::InvariantCulture) }
            elseif ($pv -isnot [hashtable]) { $relaunch += "-$k"; $relaunch += [string]$pv }
        }
        & $ps64 @relaunch
        exit $LASTEXITCODE
    }
}
try { [Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::InvariantCulture } catch { }
try { [Diagnostics.Process]::GetCurrentProcess().PriorityClass = [Diagnostics.ProcessPriorityClass]::BelowNormal } catch { }

$RunUtc = (Get-Date).ToUniversalTime()
$Stamp = $RunUtc.ToString('yyyyMMdd-HHmmss')
$IsWin = ($env:OS -eq 'Windows_NT')
$Sep = [IO.Path]::DirectorySeparatorChar
$Offline = [bool]$OfflineRoot
if ($Since.Kind -eq 'Unspecified') { $SinceUtc = [datetime]::SpecifyKind($Since, 'Utc') } else { $SinceUtc = $Since.ToUniversalTime() }
$SinceStr = $SinceUtc.ToString('yyyy-MM-dd HH:mm:ss')

$Errors = New-Object System.Collections.Generic.List[string]
$Notes = New-Object System.Collections.Generic.List[string]
$Skipped = New-Object System.Collections.Generic.List[string]
$Unmapped = New-Object System.Collections.Generic.List[string]

function JP { param([string]$Base, [string[]]$Parts) foreach ($x in $Parts) { $Base = PJ $Base $x }; return $Base }

if ($Offline) {
    if ($OfflineRoot -match '^[A-Za-z]:$') { $OfflineRoot = $OfflineRoot + '\' }
    try { $Root = (Resolve-Path -LiteralPath $OfflineRoot -ErrorAction Stop).ProviderPath.TrimEnd('\', '/') }
    catch { Write-Output "RESULT: INCOMPLETE - offline root not found: $OfflineRoot"; exit 3 }
    $WinDir = $null
    foreach ($cand in @('Windows', 'WINNT')) { $t = PJ $Root $cand; if (-not $WinDir -and (TP (PJ $t 'System32'))) { $WinDir = $t } }
    if (-not $WinDir) {
        foreach ($d in @(Get-ChildItem -LiteralPath ($Root + $Sep) -Directory -Force -ErrorAction SilentlyContinue)) { if (-not $WinDir -and (TP (PJ (PJ $d.FullName 'System32') 'config'))) { $WinDir = $d.FullName } }
    }
    if (-not $WinDir) { Write-Output "RESULT: INCOMPLETE - no Windows folder found under $Root. Point -OfflineRoot at the root of the image's system volume."; exit 3 }
    $HostLabel = if ($Label) { $Label } else { 'offline-image' }
} else {
    $WinDir = $env:windir
    $Root = $env:SystemDrive
    $HostLabel = if ($Label) { $Label } elseif ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { 'host' }
}
$HostLabel = $HostLabel -replace '[^\w.\-]', '_'
$Sys32Dir = PJ $WinDir 'System32'
if (-not $Offline -and $Wow64 -and (TP (PJ $WinDir 'Sysnative'))) { $Sys32Dir = PJ $WinDir 'Sysnative'; [void]$Notes.Add('Running as a 32-bit process on 64-bit Windows. Files were read through Sysnative, but registry checks saw the 32-bit view. Rerun from 64-bit PowerShell for full coverage.') }
$ProgramDataDir = if ($Offline) { PJ $Root 'ProgramData' } elseif ($env:ProgramData) { $env:ProgramData } else { PJ $Root 'ProgramData' }
$UsersDir = PJ $Root 'Users'

$IsAdmin = $true
if ($IsWin) {
    try { $IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
    catch { $IsAdmin = $false }
}

$OutputDirDefaulted = -not $OutputDir
if (-not $OutputDir) { $OutputDir = if ($Offline) { PJ (Get-Location).ProviderPath 'NemesIIS-Triage' } else { PJ $ProgramDataDir 'NemesIIS-Triage' } }
$BaseName = "NemesIIS-$HostLabel-$Stamp"
$TrustedOwners = @('S-1-5-32-544', 'S-1-5-18', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$MySid = $null
if ($IsWin) { try { $MySid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value; $TrustedOwners += $MySid } catch { } }
function New-PrivateDir([string]$Path) {
    if (-not $IsWin) { [void](New-Item -ItemType Directory -Path $Path -ErrorAction Stop); return }
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($s in @(@('S-1-5-32-544', 'S-1-5-18', $MySid) | Where-Object { $_ } | Select-Object -Unique)) {
        $rule = New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($s)), [Security.AccessControl.FileSystemRights]::FullControl, ([Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'), [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule)
    }
    try { [void][IO.Directory]::CreateDirectory($Path, $acl) }
    catch { if ($Offline) { [void](New-Item -ItemType Directory -Path $Path -ErrorAction Stop) } else { throw } }
}
$RunDir = $null
$fallbackParent = if ($env:TEMP) { $env:TEMP } else { [IO.Path]::GetTempPath() }
foreach ($parent in @($OutputDir, $fallbackParent)) {
    if ($RunDir) { break }
    try {
        if (-not (TP $parent)) { [void](New-Item -ItemType Directory -Path $parent -Force -ErrorAction Stop) }
        $pi = Get-Item -LiteralPath $parent -Force -ErrorAction Stop
        if ($pi.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'it is a junction or symbolic link' }
        if ($IsWin -and -not $Offline -and ($parent -ne $OutputDir -or $OutputDirDefaulted)) {
            $owner = $pi.GetAccessControl([Security.AccessControl.AccessControlSections]::Owner).GetOwner([Security.Principal.SecurityIdentifier]).Value
            if ($TrustedOwners -notcontains $owner) { throw "it is owned by $owner, not an administrator or SYSTEM" }
        }
        $cand = PJ $pi.FullName $BaseName
        if (TP $cand) { $cand = "$cand-$PID" }
        if (TP $cand) { throw "$cand already exists" }
        New-PrivateDir $cand
        $RunDir = $cand
    } catch { [void]$Errors.Add("Output folder $parent was not used: $($_.Exception.Message)") }
}
if (-not $RunDir) {
    Write-Output "RESULT: INCOMPLETE - no safe output folder could be created ($($Errors -join ' | '))"
    Write-Output ("NEMESIIS|{0}|INCOMPLETE|exit=3|error=no safe output folder" -f $HostLabel)
    exit 3
}
$OutputDir = $RunDir
$ReportPath = PJ $OutputDir "$BaseName.txt"
$JsonPath = PJ $OutputDir "$BaseName.json"
$ZipPath = PJ $OutputDir "$BaseName-evidence.zip"

function Resolve-TargetPath([string]$Path) {
    if (-not $Path) { return $null }
    $p = $Path.Trim().Trim('"')
    if ($Offline) {
        $sdl = $OfflineSystemDrive.Substring(0, 1).ToUpperInvariant()
        $p = $p -ireplace '%SystemDrive%', ($sdl + ':')
        $p = $p -ireplace '%(windir|SystemRoot)%', ($sdl + ':\' + (Split-Path $WinDir -Leaf))
        $p = $p -ireplace '%ProgramData%', ($sdl + ':\ProgramData')
        if ($p -match '^([A-Za-z]):(.*)$') {
            $dl = $Matches[1].ToUpperInvariant(); $rest = $Matches[2]; $mapped = $null
            if ($OfflineDriveMap) { foreach ($k in @($OfflineDriveMap.Keys)) { if (-not $mapped -and ([string]$k).TrimEnd(':', '\').ToUpperInvariant() -eq $dl) { $mapped = ([string]$OfflineDriveMap[$k]).TrimEnd('\', '/') } } }
            if ($mapped) { $p = $mapped + $rest }
            elseif ($dl -eq $sdl) { $p = $Root + $rest }
            else { if (-not $Unmapped.Contains($p)) { [void]$Unmapped.Add($p) }; return $null }
        }
        elseif ($p -match '^\\\\') { if (-not $Unmapped.Contains($p)) { [void]$Unmapped.Add($p) }; return $null }
        elseif ($p -match '%\w+%') { if (-not $Unmapped.Contains($p)) { [void]$Unmapped.Add($p) }; return $null }
        if ($Sep -eq '/') { $p = $p.Replace('\', '/') }
        $fullRaw = $null; $full = $null; try { $fullRaw = [IO.Path]::GetFullPath($p); $full = $fullRaw.TrimEnd('\', '/') } catch { }
        $inside = $false
        if ($full) {
            $bases = @($Root); if ($OfflineDriveMap) { foreach ($k in @($OfflineDriveMap.Keys)) { $bases += [string]$OfflineDriveMap[$k] } }
            foreach ($b in $bases) { $bt = ([string]$b).TrimEnd('\', '/'); if ($bt -and ($full -ieq $bt -or $full.StartsWith($bt + $Sep, [StringComparison]::OrdinalIgnoreCase))) { $inside = $true } }
        }
        if (-not $inside) { if (-not $Unmapped.Contains($Path)) { [void]$Unmapped.Add($Path) }; return $null }
        return $fullRaw
    } else {
        $p = [Environment]::ExpandEnvironmentVariables($p)
    }
    if ($Sep -eq '/') { $p = $p.Replace('\', '/') }
    return $p
}

function Get-Sha256([string]$Path) {
    $fs = $null; $sha = $null
    try {
        $fs = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]'ReadWrite, Delete'))
        $sha = [Security.Cryptography.SHA256]::Create()
        return ([BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '')
    } catch { return $null }
    finally { if ($fs) { $fs.Dispose() }; if ($sha) { $sha.Dispose() } }
}

function Read-Text([string]$Path) {
    $fs = $null; $sr = $null
    try {
        $fs = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]'ReadWrite, Delete'))
        $sr = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8, $true)
        return $sr.ReadToEnd()
    } catch { return $null }
    finally { if ($sr) { $sr.Dispose() } elseif ($fs) { $fs.Dispose() } }
}
function Read-Bytes([string]$Path) {
    $fs = $null
    try {
        $fs = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]'ReadWrite, Delete'))
        $buf = New-Object byte[] ([int]$fs.Length); $off = 0
        while ($off -lt $buf.Length) { $got = $fs.Read($buf, $off, $buf.Length - $off); if ($got -le 0) { break }; $off += $got }
        return , $buf
    } catch { return $null }
    finally { if ($fs) { $fs.Dispose() } }
}
function Get-FilesSafe([string]$Path, [string]$Filter, $Errs) {
    if (-not (TP $Path)) { return }
    $top = $null; try { $top = New-Object IO.DirectoryInfo($Path) } catch { return }
    if ($Offline -and ($top.Attributes -band [IO.FileAttributes]::ReparsePoint)) { if ($null -ne $Errs) { [void]$Errs.Add("$Path is a junction or symbolic link inside the image; not followed") }; return }
    $stack = New-Object 'System.Collections.Generic.Stack[System.IO.DirectoryInfo]'
    $stack.Push($top)
    while ($stack.Count -gt 0) {
        $dir = $stack.Pop(); $fl = $null; $dl = $null
        try { $fl = $dir.GetFiles($Filter) } catch { if ($null -ne $Errs) { [void]$Errs.Add("$($dir.FullName): $($_.Exception.Message)") } }
        try { $dl = $dir.GetDirectories() } catch { }
        if ($dl) { foreach ($sub in $dl) { if (-not ($sub.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $stack.Push($sub) } } }
        if ($fl) { foreach ($fi in $fl) { $fi } }
    }
}
function Fmt-Utc($d) { if ($d) { return ([datetime]$d).ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) + 'Z' } return $null }
function Cut([string]$s, [int]$n) { if ($s -and $s.Length -gt $n) { return $s.Substring(0, $n) + '...' } return $s }
$Findings = New-Object System.Collections.Generic.List[object]
$SuspectFiles = New-Object System.Collections.Generic.List[string]
function Add-Finding([string]$Severity, [string]$Category, [string]$Item, [string]$Detail, $WhenUtc) {
    $Findings.Add([pscustomobject]@{ Severity = $Severity; Category = $Category; Item = $Item; Detail = $Detail; WhenUtc = (Fmt-Utc $WhenUtc) })
}

$IocSourceIps = @(
    '38.75.137.171',
    '159.65.90.60', '143.110.248.102', '137.184.195.44', '159.223.33.120', '178.62.196.82', '134.209.214.41', '138.197.154.169',
    '162.243.114.228', '134.209.196.5', '178.128.46.165', '64.227.158.5', '23.166.88.228',
    '38.107.226.234', '68.168.29.23', '67.220.7.79', '23.166.88.28', '38.114.120.119', '38.91.106.108', '68.168.29.21', '23.166.88.129',
    '169.197.142.15', '67.220.73.34', '38.143.66.60', '67.220.85.202', '68.164.5.119', '38.91.107.112',
    '192.236.152.52', '23.95.230.28', '188.253.112.109', '47.103.211.180', '69.48.229.121', '69.8.136.156', '92.118.204.235',
    '146.0.236.50', '43.167.217.64', '146.70.14.25', '211.167.38.218', '211.167.38.226', '186.190.215.154')
$IocInfraIps = @(
    '149.104.111.71', '180.71.194.241', '134.255.225.217', '132.243.175.158', '38.33.137.165', '129.226.91.205', '38.102.85.181',
    '45.39.198.18', '104.243.43.115', '149.56.17.168', '38.242.137.130', '59.96.60.100', '179.43.175.22', '45.248.9.172', '45.86.68.64')
$IocDomains = @(
    'kaquanhao.oss-cn-hongkong.aliyuncs.com', 'sslip.io', 'f1push-eino.workers.dev', '888317.xyz', 'nip.io',
    'moneroocean.stream', 'filebin.net/nemesiis2026', 'un.info.np')
$IocHashes = @{
    '1a7e72ba208a6bf250530ff5b7796fda7aa23fb7db9ddcde0f894675b48529c0' = 'recovery-stage.ps1'
    '1e2d3265e4b6eb47f79a5b0aa7c81e809aece78f302b328054dce44be4e11e96' = 'Administrator_svc.ps1'
    '3759c83512fb5e5012177285393a5ddcc3b221ca426373da997d5dd7dc029adb' = 'miner install batch script'
    '5ca0e85ccae777ee3e0ffcf3588bc7fe03229753f4e9e49331426ef7a28c1257' = 'NukeRAT'
    '904f2ba6d5a4d7d1987170f87d21b6d8c2cb32dc17bb2a3576e168ea2fd6dbb9' = 'EfsRuntime.cs.gz'
    '90a17fd47fe1042cd86ae32fba8d9a5ccdef6162578d9c384fe534112700fb64' = 'Invoke-ConPtyShell.ps1'
    '92e0ef107b8f1091b57d552075417d246cb2ece5abef48c85da58d63c4bb7bbd' = 'x loader script'
    '99d8cac47b4375cc521d625fdbb3ef80dd735fb0b698c79b5d43dac1fb974820' = 'ASPX webshell'
    '9a8e9d587b570d4074f1c8317b163aa8d0c566efd88f294d9d85bc7776352a28' = 'GodPotato-NET4.exe'
    '9b37d451a5ff56a337a5398713326e98b07f70c672e3a1fd642dfc68a016d97b' = 'Rust miner dropper'
    'a50d9954c0a50e5804065a8165b18571048160200249766bfa2f75d03c8cb6d0' = 'svchost malware'
    '7ae476e5512cfc5a1b8e43047ffd4e9d04b0e5d4ba80db5e1c0f3c99f655ebfe' = 'FinalNimAgent.exe'
    '0d3f761873a729132988c52770e8aa379724e582bf37fc917c07e05bed1a7fa3' = 'miner config tesst.json'
    '30f1d6969e87afd2412be26dcd1bf2327345a76f718c40bddd5691f6123d28a2' = 'netsrv.exe miner'
    '29034afdc04c9ba19b0c14c4f62ac3adecebd161366f4dcb511f170b47bc4faa' = 'netsrv.exe miner'
    'f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41' = 'nw.exe / malicious svchost.exe'
    '49802358d111c1e28a9919f50cc3e42f146381ec27bf3135c32035866ff3f377' = 'Wmdrb loader'
    '848b00a1917641c94c516f7df6f76cd15430067227fdcb8dbefb75645c8f2259' = 'cve.exe'
    '64e12790ce9c2034a88f5ab07bbce5ff7f44a0709e06b908a52df239b0ab8cdb' = 'side-loaded WINMM.dll'
    'a976f0d51770b827dc18a34203d5553d09c95834183e8a614b648ce5f8963e01' = 'config_oegzvp.tmp'
}

$RxOpt = [Text.RegularExpressions.RegexOptions]'IgnoreCase, Compiled, CultureInvariant'
function RX([string]$Pattern) { return (New-Object regex -ArgumentList $Pattern, $RxOpt) }
$Q = '[\x22\u201C\u201D\uFF02]'
$IpAlt = (($IocSourceIps + $IocInfraIps) | ForEach-Object { [regex]::Escape($_) }) -join '|'
$DomAlt = ($IocDomains | ForEach-Object { [regex]::Escape($_) }) -join '|'
$RxIocInfra = RX ('(?<![\d.])(' + $IpAlt + ')(?![\d.])|' + $DomAlt)
$IocIpSet = New-Object 'System.Collections.Generic.HashSet[string]'
foreach ($i in $IocSourceIps + $IocInfraIps) { [void]$IocIpSet.Add($i) }

$UrlIndicators = [ordered]@{
    'path-prefix'               = RX ('^/:' + $Q + ',1\)')
    'winsxs-webadmin'           = RX ('WinSxS|aspnet_webadmin')
    'vb-injection'              = RX ('Shared[+\s]Sub[+\s]New|#If[+\s]P=|#Const[+\s]P=|Sub[+\s]R\(__ctrl\)|#End[+\s]?ExternalSource')
    'multidot-traversal'        = RX ('(/\.{3,}){2,}')
    'query-backslash-traversal' = RX ('\?\\{1,2}\.\.\\')
    'payload-keyword'           = RX ('WScript\.Shell|ProcessStartInfo|s_autogenKeys|machineKey|FromBase64String|HttpContext\.Current')
    'unicode-breakout'          = RX ('[\u201C\u201D\uFF02\u2028\u2029]|\u00E2\u20AC|%E2%80%(9C|9D|A8|A9)|%EF%BC%82|%u(201c|201d|2028|2029|ff02)')
    'cookieless-token'          = RX ('\((X|S)\([^)]*\)\)')
    'readback'                  = RX ('/(o_[a-z0-9]{6}|nmx_[0-9a-f]{8})\.txt(\?|$)')
    'probe-path'                = RX ('nemesiis-probe\.aspx|NonexistantProbe\.aspx\.js|iisstart\.htm\.js')
    'ioc-infrastructure-in-url' = RX ('(?<![\d.])(' + $IpAlt + ')(?![\d.])|' + $DomAlt)
}
$StrongIndicators = @('path-prefix', 'winsxs-webadmin', 'vb-injection', 'multidot-traversal')
$RxUa = RX ('nemesiis|exposure-check|iis2bleed')
$RxShortName = RX ('/[^/?~]{1,8}~\d+(\.[A-Za-z0-9]{1,3})?(?=$|[/?;])')
$RxBleedRange = RX ('bytes=\s*(\d+)\s*-\s*,\s*(\d+)\s*-')
$BleedKbs = @('KB5134635', 'KB5134633', 'KB5133464', 'KB5134640', 'KB5135566', 'KB5135659', 'KB5135564', 'KB5134642')
$RxPre = RX ('~\d|%7[Ee]\d|\s206\s|iis2bleed|WinSxS|aspnet_webadmin|/\.{3,}/|Shared[+\s]Sub[+\s]New|#If[+\s]P=|nemesiis|exposure-check|/:' + $Q + ',1\)|[\u201C\u201D\uFF02\u2028\u2029]|\u00E2\u20AC|%E2%80%(9C|9D|A8|A9)|%EF%BC%82|%u(201c|201d|2028|2029|ff02)|\?\\{1,2}\.\.\\|/(o_[a-z0-9]{6}|nmx_[0-9a-f]{8})\.txt|NonexistantProbe|iisstart\.htm\.js|WScript\.Shell|ProcessStartInfo|s_autogenKeys|(?<![\d.])(' + $IpAlt + ')(?![\d.])')
$RxCachePayload = RX ('WinSxS|aspnet_webadmin|/\.{3,}/|Sub\s+New|#If|#Const|#ExternalSource|^/:' + $Q)

$RxCmdIoc = RX ('NEMESIIS|echo RCE:|set /a \d{8}-1|\\o_[a-z0-9]{6}\.txt|AutoGenKeys|machineKey|certutil(\.exe)?\s[^\r\n]{0,400}?(-decode|-urlcache)|echo\|set /p=|Validate cluster|PAAjACAAVgBhAGwAaQBkAGEAdABl|GodPotato|ConPtyShell|FinalNimAgent|avkiller|v8agent|zz_probe|ARTEX-P5-|ENDNMSS|169\.254\.169\.254|metadata\.google\.internal|(?<![\d.])(' + $IpAlt + ')(?![\d.])|' + $DomAlt)
$RxRecon = RX ('\b(whoami|hostname|ipconfig|systeminfo|tasklist|netstat|nltest|cmdkey|schtasks|appcmd|arp -a|route print)\b|\bnet1?(\.exe)?\s+(user|view|group|localgroup)|reg(\.exe)?\s+query|findstr|unattend\.xml|APP_POOL_CONFIG|Get-ChildItem Env:')
$SuspiciousChildren = @('cmd.exe', 'powershell.exe', 'pwsh.exe', 'sqlps.exe', 'whoami.exe', 'hostname.exe', 'nslookup.exe', 'certutil.exe', 'curl.exe',
    'cscript.exe', 'wscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'bitsadmin.exe', 'reg.exe', 'findstr.exe', 'schtasks.exe', 'net.exe', 'net1.exe',
    'nltest.exe', 'ipconfig.exe', 'systeminfo.exe', 'tasklist.exe', 'netstat.exe', 'arp.exe', 'cmdkey.exe', 'wmic.exe', 'sc.exe', 'appcmd.exe')
$ShellChildren = @('cmd.exe', 'powershell.exe', 'pwsh.exe')
$CompilerChildren = @('vbc.exe', 'csc.exe', 'cvtres.exe')

$RxWebName = RX ('^(ant\.aspx|w[0-9a-f]{8}\.aspx|_vti_[0-9a-f]{6}\.aspx|resp1a2b3\.aspx|nms_k7p\.aspx|r399db\.txt|zz_probe\.txt|nemesiis-probe\.aspx)$')
$RxDropHigh = RX ('^(o_[a-z0-9]{6}\.txt|nmx_[0-9a-f]{8}\.txt|(svchost|svc|gp|iis2|nm-helper|netsrv|netsvc|winsvc|FinalNimAgent|GodPotato[\w\-]*|v8agent|cve|nw|AGHelper_x64|zoom)\.exe|p\.ps1|\.X83d322-u|hdbnljaf.*|s\.b64|zz_probe\.txt|recovery-stage\.ps1|Administrator_svc\.ps1|b\.bat|WINMM\.dll|avkiller_2d\.zip|config_oegzvp\.tmp|EfsRuntime\.cs\.gz)$')
$RxDropReview = RX ('^(KB\d+\.tmp|install\.ps1|o|e)$')
$RxExecExt = RX ('\.(exe|dll|ps1|bat|cmd|vbs|js|hta|scr|msi)$')
$RxWebshellBody = RX ('cmd(\.exe)?\s*/c|Process\.Start|ProcessStartInfo|eval\s*\(\s*Request|WScript\.Shell|FromBase64String|Assembly\.Load')
$RxTaskHigh = RX ('^(MicrosoftEdgeUpdateTask[0-9a-f]{4}|WinComponent|WinWatchdog)$')
$RxTaskReview = RX ('^WinUpdate$')
$RxTaskCmd = RX ('\\Temp\\|\\ProgramData\\[^\\]+\.(exe|cmd|bat|ps1)|\\Users\\Public\\|-enc|certutil|mshta|EdgeComponentStaging|netsvc')
$RxStartupHigh = RX ('^(MicrosoftEdgeUpdate\.cmd|[0-9a-f]{8}_svc\.cmd|WinComponent\.lnk)$')
$ScriptExts = @('.aspx', '.ashx', '.asmx', '.asax', '.ascx', '.cshtml', '.vbhtml', '.asp', '.asa')
$AspNetPageExts = @('.aspx', '.ashx', '.asmx')

$FixedBuilds = [ordered]@{ '4.6.2-4.7.2' = '4.7.4152.0'; '4.8' = '4.8.4813.0'; '4.8.1' = '4.8.9366.0'; '4.8.1 (Win11 26H2)' = '4.8.10011.0'; '3.5 (2016)' = '2.0.50727.8990'; '3.5 (2019)' = '2.0.50727.9077'; '3.5 (2022+)' = '2.0.50727.9192' }
$PatchKbs = @('KB5134786', 'KB5137295', 'KB5137290', 'KB5137289', 'KB5137287', 'KB5137284', 'KB5137282', 'KB5137288', 'KB5137285', 'KB5137297', 'KB5138063', 'KB5137299')

$Iis = [ordered]@{ ConfigFound = $false; Sites = @(); Pools = @(); LogDirs = @(); WebRoots = @(); ManagedPools = 0 }
$cfgDir = JP $Sys32Dir @('inetsrv', 'config')
$ahPath = PJ $cfgDir 'applicationHost.config'
$ahUnreadable = $false; $siteTagCount = 0
$redirText = Read-Text (PJ $cfgDir 'redirection.config')
if ($redirText) {
    $rm = [regex]::Match($redirText, '(?is)<configurationRedirection\b[^>]*\benabled\s*=\s*"true"[^>]*>')
    if ($rm.Success) {
        $rpm = [regex]::Match($rm.Value, '(?i)\bpath\s*=\s*"([^"]+)"')
        $shared = if ($rpm.Success) { Resolve-TargetPath $rpm.Groups[1].Value } else { $null }
        $sharedFile = if ($shared) { PJ $shared 'applicationHost.config' } else { $null }
        if ($sharedFile -and (TP $sharedFile)) { $ahPath = $sharedFile; [void]$Notes.Add("IIS shared configuration is enabled; applicationHost.config was read from $shared.") }
        else { [void]$Notes.Add("IIS shared configuration is enabled ($($rpm.Groups[1].Value)) but could not be read. The local applicationHost.config was used and may be out of date.") }
    }
}
$logDirList = New-Object System.Collections.Generic.List[string]
$webRootList = New-Object System.Collections.Generic.List[string]
$defaultLogRoot = Resolve-TargetPath '%SystemDrive%\inetpub\logs\LogFiles'
if ($defaultLogRoot) { [void]$logDirList.Add($defaultLogRoot) }
$ahText = $null
if (TP $ahPath) { $ahText = Read-Text $ahPath; if (-not $ahText) { $ahUnreadable = $true; [void]$Errors.Add("applicationHost.config could not be read: $ahPath") } }
if ($ahText) {
    $Iis.ConfigFound = $true
    $siteTagCount = [regex]::Matches($ahText, '(?i)<site\s').Count
    try {
        $xs = New-Object Xml.XmlReaderSettings; $xs.DtdProcessing = [Xml.DtdProcessing]::Prohibit; $xs.XmlResolver = $null
        $xr = [Xml.XmlReader]::Create((New-Object IO.StringReader($ahText)), $xs)
        try { $ahXml = New-Object Xml.XmlDocument; $ahXml.XmlResolver = $null; $ahXml.Load($xr) } finally { $xr.Close() }
        $ah = $ahXml.configuration.'system.applicationHost'
        $siteDefaultLog = $ah.sites.siteDefaults.logFile.directory
        if (-not $siteDefaultLog) { $siteDefaultLog = '%SystemDrive%\inetpub\logs\LogFiles' }
        $poolDefaultClr = $ah.applicationPools.applicationPoolDefaults.managedRuntimeVersion
        if ($null -eq $poolDefaultClr) { $poolDefaultClr = 'v4.0' }
        $pools = New-Object System.Collections.Generic.List[object]
        foreach ($p in @($ah.applicationPools.add)) {
            if ($null -eq $p) { continue }
            $clr = if ($p.HasAttribute('managedRuntimeVersion')) { $p.GetAttribute('managedRuntimeVersion') } else { $poolDefaultClr }
            $idt = $p.processModel.identityType; if (-not $idt) { $idt = 'ApplicationPoolIdentity' }
            $pools.Add([pscustomobject]@{ Name = $p.name; ManagedRuntime = $clr; IdentityType = $idt; UserName = $p.processModel.userName })
        }
        $Iis.Pools = $pools.ToArray()
        $Iis.ManagedPools = @($pools | Where-Object { $_.ManagedRuntime }).Count
        $sites = New-Object System.Collections.Generic.List[object]
        foreach ($s in @($ah.sites.site)) {
            if ($null -eq $s) { continue }
            $ld = $s.logFile.directory; if (-not $ld) { $ld = $siteDefaultLog }
            $ldResolved = Resolve-TargetPath $ld
            if ($ldResolved) { $sl = PJ $ldResolved ("W3SVC" + $s.id); if (-not $logDirList.Contains($sl)) { [void]$logDirList.Add($sl) }; if (-not $logDirList.Contains($ldResolved)) { [void]$logDirList.Add($ldResolved) } }
            $apps = New-Object System.Collections.Generic.List[object]
            foreach ($a in @($s.application)) {
                if ($null -eq $a) { continue }
                foreach ($v in @($a.virtualDirectory)) {
                    if ($null -eq $v) { continue }
                    $pp = Resolve-TargetPath $v.physicalPath
                    $apps.Add([pscustomobject]@{ Path = ($a.path + $v.path).Replace('//', '/'); Pool = $a.applicationPool; PhysicalPath = $v.physicalPath })
                    if ($pp -and -not $webRootList.Contains($pp)) { [void]$webRootList.Add($pp) }
                }
            }
            $bind = @(foreach ($b in @($s.bindings.binding)) { if ($b) { $b.protocol + ' ' + $b.bindingInformation } })
            $sites.Add([pscustomobject]@{ Name = $s.name; Id = $s.id; Bindings = $bind; Apps = $apps.ToArray(); LogDirectory = $ld })
        }
        $Iis.Sites = $sites.ToArray()
        $central = $ah.log.centralW3CLogFile.directory
        if ($central -and $ah.log.centralLogFileMode -and $ah.log.centralLogFileMode -ne 'Site') { $c = Resolve-TargetPath $central; if ($c -and -not $logDirList.Contains($c)) { [void]$logDirList.Add($c) } }
    } catch {
        [void]$Errors.Add("applicationHost.config is not valid XML ($($_.Exception.Message)). Site paths and log folders were extracted by pattern instead.")
        foreach ($m in [regex]::Matches($ahText, '(?i)\bphysicalPath\s*=\s*"([^"]+)"')) { $pp = Resolve-TargetPath $m.Groups[1].Value; if ($pp -and -not $webRootList.Contains($pp)) { [void]$webRootList.Add($pp) } }
        foreach ($m in [regex]::Matches($ahText, '(?is)<(?:logFile|centralW3CLogFile|centralBinaryLogFile)\b[^>]*?\bdirectory\s*=\s*"([^"]+)"')) { $ld = Resolve-TargetPath $m.Groups[1].Value; if ($ld -and -not $logDirList.Contains($ld)) { [void]$logDirList.Add($ld) } }
    }
}
$wwwroot = Resolve-TargetPath '%SystemDrive%\inetpub\wwwroot'
if ($wwwroot -and -not $webRootList.Contains($wwwroot)) { [void]$webRootList.Add($wwwroot) }
$Iis.LogDirs = @($logDirList | Where-Object { $_ -and (TP $_) })
$Iis.WebRoots = @($webRootList | Where-Object { $_ -and (TP $_) } | Sort-Object -Unique)
if ($Unmapped.Count) { [void]$Notes.Add("Paths on drives outside the mounted image were not checked: " + (($Unmapped | Select-Object -First 8) -join '; ')) }

$netRoot = PJ $WinDir 'Microsoft.NET'
$fwDirs = @()
if (TP $netRoot) {
    $fwDirs = @(Get-ChildItem -LiteralPath $netRoot -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'Framework*' } |
        ForEach-Object { Get-ChildItem -LiteralPath $_.FullName -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^v\d' } })
}
$configFiles = New-Object System.Collections.Generic.List[string]
foreach ($d in $fwDirs) {
    foreach ($rel in @(@('Config', 'web.config'), @('Config', 'machine.config'), @('aspnet.config'))) { $f = JP $d.FullName $rel; if (TP $f) { [void]$configFiles.Add($f) } }
}
$w3cfg = JP $Sys32Dir @('inetsrv', 'w3wp.exe.config'); if (TP $w3cfg) { [void]$configFiles.Add($w3cfg) }
$siteConfigs = @(foreach ($r in $Iis.WebRoots) { $f = PJ $r 'web.config'; if (TP $f) { $f } })
foreach ($f in $siteConfigs) { [void]$configFiles.Add($f) }
$configText = @{}
foreach ($f in $configFiles) { $t = Read-Text $f; if ($t) { $configText[$f] = $t } }

function Get-PayloadAnalysis([string]$Text, [bool]$FromLog) {
    $t = $Text
    if ($FromLog) { if ($t.IndexOf('%') -ge 0) { try { $t = [uri]::UnescapeDataString($t) } catch { } }; $t = $t.Replace('+', ' ') }
    $t = [regex]::Replace($t, '[\u201C\u201D\uFF02]', '"')
    $t = [regex]::Replace($t, '"/"\.Substring\(0,\s*0\)', '""')
    $ph = [string][char]0xE000
    $t = [regex]::Replace($t, '(?i)ChrW?\((\d{1,5})\)', [Text.RegularExpressions.MatchEvaluator] { param($m) $n = [int]$m.Groups[1].Value; if ($n -gt 65535) { $m.Value } elseif ($n -eq 34) { '"' + [string][char]0xE000 + '"' } else { '"' + [string][char]$n + '"' } })
    do { $prev = $t; $t = [regex]::Replace($t, '"\s*&\s*"', '') } while ($t -ne $prev)
    $cmds = New-Object System.Collections.Generic.List[string]
    $fn = [regex]::Match($t, '(?i)\.FileName\s*=\s*"([^"]*)"'); $ar = [regex]::Match($t, '(?i)\.Arguments\s*=\s*"([^"]*)"')
    if ($fn.Success -or $ar.Success) { [void]$cmds.Add(($fn.Groups[1].Value + ' ' + $ar.Groups[1].Value).Trim()) }
    foreach ($m in [regex]::Matches($t, '(?i)\.(Exec|Run)\(\s*"([^"]*)"')) { [void]$cmds.Add($m.Groups[2].Value) }
    foreach ($m in [regex]::Matches($t, '(?i)\bShell\(\s*"([^"]*)"')) { [void]$cmds.Add($m.Groups[1].Value) }
    $cmdArr = @($cmds | ForEach-Object { $_.Replace($ph, '"') } | Where-Object { $_ })
    $t = $t.Replace($ph, '"')
    $decoded = @()
    foreach ($c in $cmdArr) {
        $m = [regex]::Match($c, '(?i)-e(nc(odedcommand)?)?\s+([A-Za-z0-9+/= ]{16,})')
        if ($m.Success) { try { $b = $m.Groups[3].Value.Trim(); if ($FromLog) { $b = $b.Replace(' ', '+') } else { $b = $b.Replace(' ', '') }; $decoded += [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($b)) } catch { } }
    }
    $scan = $t + "`n" + ($cmdArr -join "`n") + "`n" + ($decoded -join "`n")
    $types = New-Object System.Collections.Generic.List[string]
    if ($scan -match '(?i)machineKey|s_autogenKeys|AutoGenKeys|ValidationKey|DecryptionKey') { [void]$types.Add('machinekey-theft') }
    if ($scan -match '(?i)Process\.Start|ProcessStartInfo|WScript\.Shell|\bShell\(|cmd(\.exe)?\s*/c|powershell') { [void]$types.Add('command-execution') }
    if ($scan -match '(?i)File\.(Write|Append)|StreamWriter|FileStream|certutil\s[^\r\n]{0,400}?-decode|echo\|set /p|cmd(\.exe)?\s*/c[^\r\n]{0,400}?>\s*\S|Out-File|Set-Content') { [void]$types.Add('file-write') }
    if ($scan -match '(?i)DownloadString|DownloadFile|WebClient|Invoke-WebRequest|\birm\b|\biwr\b|certutil\s[^\r\n]{0,400}?-urlcache|bitsadmin|Start-BitsTransfer|curl(\.exe)?\s') { [void]$types.Add('download') }
    if ($scan -match '(?i)findstr[^\r\n]{0,400}?(password|secret|connectionString|AWS_|machineKey)|cmdkey|unattend\.xml|Winlogon') { [void]$types.Add('credential-search') }
    if ($scan -match '(?i)Environment\.MachineName|OSVersion|AppDomainAppPath|AppDomainAppVirtualPath') { [void]$types.Add('host-info-disclosure') }
    if ($scan -match '169\.254\.169\.254|metadata\.google\.internal') { [void]$types.Add('cloud-metadata') }
    if ($scan -match '(?i)Assembly\.Load|Reflection\.Assembly') { [void]$types.Add('in-memory-assembly') }
    if ($RxIocInfra.IsMatch($scan)) { [void]$types.Add('known-infrastructure') }
    if ($types.Count -eq 0) { if ($scan -match '(?i)\.Headers\(|\.Write\(') { [void]$types.Add('marker-only') } else { [void]$types.Add('unclassified') } }
    $tok = [regex]::Match($Text, "'([0-9a-f]{8})(?![0-9a-f])")
    return [pscustomobject]@{ Types = $types.ToArray(); Commands = $cmdArr; DecodedPowerShell = $decoded; Token = $(if ($tok.Success) { $tok.Groups[1].Value } else { $null }) }
}

function Get-Norm([string]$s) {
    if (-not $s) { return '' }
    if ($s.IndexOf('%') -ge 0) { try { $s = [uri]::UnescapeDataString($s) } catch { } }
    return ([regex]::Replace($s, '[\s+\u2028\u2029]', '')).ToLowerInvariant()
}

$cacheRoots = New-Object System.Collections.Generic.List[string]
foreach ($d in $fwDirs) { $t = PJ $d.FullName 'Temporary ASP.NET Files'; if (TP $t) { [void]$cacheRoots.Add($t) } }
$altCache = New-Object System.Collections.Generic.List[string]
[void]$altCache.Add((JP $WinDir @('Temp', 'Temporary ASP.NET Files')))
$UserDirs = @(Get-ChildItem -LiteralPath $UsersDir -Directory -Force -ErrorAction SilentlyContinue | Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) })
foreach ($u in $UserDirs) { [void]$altCache.Add((JP $u.FullName @('AppData', 'Local', 'Temp', 'Temporary ASP.NET Files'))) }
foreach ($u in @(Get-ChildItem -LiteralPath (PJ $WinDir 'ServiceProfiles') -Directory -Force -ErrorAction SilentlyContinue | Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) })) { [void]$altCache.Add((JP $u.FullName @('AppData', 'Local', 'Temp', 'Temporary ASP.NET Files'))) }
foreach ($t in $altCache) { if ((TP $t) -and -not $cacheRoots.Contains($t)) { [void]$cacheRoots.Add($t) } }
foreach ($f in $configText.Keys) {
    foreach ($m in [regex]::Matches($configText[$f], '(?i)tempDirectory\s*=\s*"([^"]+)"')) {
        $p = Resolve-TargetPath $m.Groups[1].Value
        if ($p -and (TP $p) -and -not $cacheRoots.Contains($p)) { [void]$cacheRoots.Add($p) }
    }
}
$cacheErrs = @(); $compiledCount = 0; $cacheUnreadable = 0
$refAsm = @{}
$CacheHits = New-Object System.Collections.Generic.List[object]
foreach ($r in $cacheRoots) {
    $e = New-Object System.Collections.Generic.List[string]
    $files = @(Get-FilesSafe $r '*.compiled' $e)
    foreach ($x in $e) { $cacheErrs += $x }
    $compiledCount += $files.Count
    foreach ($f in $files) {
        $raw = Read-Text $f.FullName
        if ($null -eq $raw) { $cacheUnreadable++; continue }
        if (-not $raw) { continue }
        $asmRef = ([regex]'assembly="([^"]*)"').Match($raw).Groups[1].Value
        if ($asmRef) { $refAsm[($f.DirectoryName + '|' + $asmRef + '.dll').ToLowerInvariant()] = $true }
        $vp = [System.Net.WebUtility]::HtmlDecode(([regex]'virtualPath="([^"]*)"').Match($raw).Groups[1].Value)
        if (-not $vp -or -not $RxCachePayload.IsMatch($vp)) { continue }
        $asm = ([regex]'assembly="([^"]*)"').Match($raw).Groups[1].Value
        $dll = if ($asm) { PJ $f.DirectoryName "$asm.dll" } else { $null }
        $dllOk = [bool]($dll -and (TP $dll))
        try { $pa = Get-PayloadAnalysis $vp $false } catch { $pa = [pscustomobject]@{ Types = @('unclassified'); Commands = @(); DecodedPowerShell = @(); Token = $null }; [void]$Errors.Add("Payload analysis failed for $($f.FullName): $($_.Exception.Message)") }
        $CacheHits.Add([pscustomobject]@{
                CompiledUtc    = Fmt-Utc $f.LastWriteTimeUtc
                CompiledTime   = $f.LastWriteTimeUtc
                Folder         = $f.DirectoryName
                CompiledFile   = $f.Name
                CompiledSha256 = Get-Sha256 $f.FullName
                Dll            = $(if ($dllOk) { Split-Path $dll -Leaf } elseif ($asm) { "$asm.dll (MISSING)" } else { $null })
                DllPath        = $(if ($dllOk) { $dll } else { $null })
                DllSha256      = $(if ($dllOk) { Get-Sha256 $dll } else { $null })
                Token          = $pa.Token
                PayloadTypes   = $pa.Types
                Commands       = $pa.Commands
                DecodedPowerShell = $pa.DecodedPowerShell
                VirtualPath    = $vp
                Norm           = Get-Norm $vp
                Requests       = 0
                BytesReturned  = 0
            })
    }
}
foreach ($e in $cacheErrs) { [void]$Errors.Add("Compile cache: $e") }
if ($cacheUnreadable) { [void]$Errors.Add("Compile cache: $cacheUnreadable .compiled file(s) could not be read.") }

$OrphanDlls = New-Object System.Collections.Generic.List[string]
$RxPageDll = RX '^App_Web_[^.]+\.(aspx|ashx|asmx|ascx|master)\.[0-9a-f]+\.[^.]+\.dll$'
$orphanReview = 0
foreach ($r in $cacheRoots) {
    foreach ($f in @(Get-FilesSafe $r 'App_Web_*.dll' $null | Where-Object { $_.LastWriteTimeUtc -ge $SinceUtc -and $RxPageDll.IsMatch($_.Name) })) {
        if ($refAsm.ContainsKey(($f.DirectoryName + '|' + $f.Name).ToLowerInvariant())) { continue }
        $hasTarget = $false
        if ($f.Length -lt 8MB) {
            try {
                $bytes = Read-Bytes $f.FullName
                if ($null -eq $bytes) { throw 'unreadable' }
                foreach ($off in 0, 1) {
                    if ($hasTarget -or $bytes.Length -le $off) { continue }
                    $u16 = [Text.Encoding]::Unicode.GetString($bytes, $off, $bytes.Length - $off)
                    if ($u16.IndexOf('aspnet_webadmin', [StringComparison]::OrdinalIgnoreCase) -ge 0 -or $u16.IndexOf('WinSxS', [StringComparison]::OrdinalIgnoreCase) -ge 0) { $hasTarget = $true }
                }
            } catch { }
        }
        if ($hasTarget) { Add-Finding 'high' 'cache-orphan-payload' $f.FullName 'Compiled page with no .compiled file that references the WinSxS webadmin page: likely an exploit payload whose .compiled file was removed' $f.LastWriteTimeUtc; [void]$OrphanDlls.Add($f.FullName) }
        else { $orphanReview++; if ($orphanReview -le 20) { Add-Finding 'review' 'cache-orphan-assembly' $f.FullName 'Compiled page inside the window with no .compiled file referencing it (often a leftover from a normal recompile)' $f.LastWriteTimeUtc } }
    }
}

function Get-LogFiles($Dirs) {
    return @(@($Dirs) | Where-Object { $_ -and (TP $_) } | ForEach-Object { $e = New-Object System.Collections.Generic.List[string]; Get-FilesSafe $_ '*.log' $e; foreach ($x in $e) { [void]$Errors.Add("IIS logs: $x") } } |
        Where-Object { $_.LastWriteTimeUtc -ge $SinceUtc } | Sort-Object FullName -Unique)
}
function Find-LogDirs {
    $found = New-Object System.Collections.Generic.List[string]
    $vols = @()
    if ($Offline) { $vols += ($Root + $Sep); if ($OfflineDriveMap) { foreach ($k in @($OfflineDriveMap.Keys)) { $vols += [string]$OfflineDriveMap[$k] } } }
    elseif ($IsWin) { try { $vols = @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady } | ForEach-Object { $_.RootDirectory.FullName }) } catch { } }
    else { $vols += $Root }
    foreach ($vol in $vols) {
        $level = @($vol)
        for ($depth = 0; $depth -lt 4 -and $level.Count -gt 0; $depth++) {
            $next = New-Object System.Collections.Generic.List[string]
            foreach ($d in $level) {
                foreach ($c in @(Get-ChildItem -LiteralPath $d -Directory -Force -ErrorAction SilentlyContinue)) {
                    if ($c.Name -match '^W3SVC\d+$') { if (-not $found.Contains($c.FullName)) { [void]$found.Add($c.FullName) }; continue }
                    if ($depth -eq 0 -and $c.Name -match '^(Windows|WINNT|Program Files|Program Files \(x86\)|ProgramData|Users|Documents and Settings|\$Recycle\.Bin|System Volume Information|Recovery|PerfLogs)$') { continue }
                    if ($c.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
                    [void]$next.Add($c.FullName)
                }
            }
            $level = $next.ToArray()
        }
    }
    return $found.ToArray()
}
$logFiles = @(Get-LogFiles $Iis.LogDirs)
if ($logFiles.Count -eq 0 -and ($Iis.ConfigFound -or $cacheRoots.Count -gt 0)) {
    $foundDirs = @(Find-LogDirs)
    $more = @(Get-LogFiles $foundDirs)
    if ($more.Count) { $logFiles = $more; $Iis.LogDirs = @($Iis.LogDirs) + @($foundDirs); [void]$Notes.Add("No IIS logs were in the configured folders. Logs were found by searching: " + (($foundDirs | Select-Object -First 6) -join '; ')) }
}
$iisLogFileCount = $logFiles.Count
$logReadErrors = 0
$httpErrDir = JP $Sys32Dir @('LogFiles', 'HTTPERR')
if ($IsWin -and -not $Offline) { try { $hd = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -Name ErrorLoggingDir -ErrorAction Stop).ErrorLoggingDir; if ($hd) { $hd2 = PJ ([Environment]::ExpandEnvironmentVariables($hd)) 'HTTPERR'; if (TP $hd2) { $httpErrDir = $hd2 } } } catch { } }
$httpErrFiles = @(Get-LogFiles @($httpErrDir))
if ($httpErrFiles.Count) { $logFiles = @($logFiles) + @($httpErrFiles) }
$archiveAll = @(@($Iis.LogDirs) | Where-Object { $_ -and (TP $_) } | ForEach-Object { Get-FilesSafe $_ '*' $null } | Where-Object { $_.Extension -match '^\.(zip|gz|7z|cab|rar)$' -and $_.LastWriteTimeUtc -ge $SinceUtc } | Sort-Object FullName -Unique)
$archiveFiles = @($archiveAll | Where-Object { $_.Extension -match '^\.(zip|gz)$' })
$archiveOther = @($archiveAll | Where-Object { $_.Extension -notmatch '^\.(zip|gz)$' })
if ($archiveOther.Count) { [void]$Notes.Add("$($archiveOther.Count) 7z/cab/rar archive(s) written inside the window sit in the IIS log folders and were not read. Extract and rerun, or review them by hand.") }
$zipOk = $true
try { Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop } catch { $zipOk = $false }
try { Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue } catch { }
$LogSources = New-Object System.Collections.Generic.List[object]
foreach ($lf in $logFiles) { $LogSources.Add([pscustomobject]@{ File = $lf; Kind = 'file'; Entry = $null; Name = $lf.FullName }) }
$archiveEntries = 0
foreach ($af in $archiveFiles) {
    if (-not $zipOk) { [void]$Errors.Add("Compressed IIS log not read (System.IO.Compression unavailable; needs .NET 4.5+): $($af.FullName)"); $logReadErrors++; continue }
    if ($af.Extension -ieq '.gz') { $LogSources.Add([pscustomobject]@{ File = $af; Kind = 'gz'; Entry = $null; Name = $af.FullName }); $archiveEntries++; continue }
    $zfs = $null; $za = $null
    try {
        $zfs = New-Object IO.FileStream($af.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]'ReadWrite, Delete'))
        $za = New-Object IO.Compression.ZipArchive($zfs, [IO.Compression.ZipArchiveMode]::Read)
        foreach ($ze in $za.Entries) { if ($ze.FullName -match '(?i)\.log$' -and $ze.Length -lt 20GB) { $LogSources.Add([pscustomobject]@{ File = $af; Kind = 'zip'; Entry = $ze.FullName; Name = "$($af.FullName)!$($ze.FullName)" }); $archiveEntries++ } }
    } catch { $logReadErrors++; [void]$Errors.Add("Compressed IIS log $($af.FullName): $($_.Exception.Message)") }
    finally { if ($za) { $za.Dispose() }; if ($zfs) { $zfs.Dispose() } }
}
$iisLogFileCount += $archiveEntries
if ($archiveFiles.Count) { $logFiles = @($logFiles) + @($archiveFiles); [void]$Notes.Add("Read $archiveEntries log file(s) from $($archiveFiles.Count) compressed archive(s) written inside the window.") }
$RxNcsa = RX '"[A-Z]+ (\S+) HTTP/[\d.]+" (\d{3}) (\d+|-)'
$computerInLogs = $null
$LogHits = New-Object System.Collections.Generic.List[object]
$BleedEvents = New-Object System.Collections.Generic.List[object]
$bleedShortClients = New-Object 'System.Collections.Generic.HashSet[string]'
$sawRangeField = $false
$weakCount = 0; $linesScanned = 0; $earliestLogLine = $null
$logFilesWithHits = New-Object 'System.Collections.Generic.HashSet[string]'
foreach ($ls in $LogSources) {
    $lf = $ls.File; $fs = $null; $sr = $null; $za = $null; $fields = @(); $n = 0; $sawData = $false
    try {
        $fs = New-Object IO.FileStream($lf.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]'ReadWrite, Delete'))
        if ($ls.Kind -eq 'gz') { $sr = New-Object IO.StreamReader((New-Object IO.Compression.GZipStream($fs, [IO.Compression.CompressionMode]::Decompress)), [Text.Encoding]::UTF8) }
        elseif ($ls.Kind -eq 'zip') { $za = New-Object IO.Compression.ZipArchive($fs, [IO.Compression.ZipArchiveMode]::Read); $ze = $za.GetEntry($ls.Entry); if (-not $ze) { throw "archive entry $($ls.Entry) not found" }; $sr = New-Object IO.StreamReader($ze.Open(), [Text.Encoding]::UTF8) }
        else { $sr = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8) }
        while ($null -ne ($line = $sr.ReadLine())) {
            $n++
            if ($line.Length -eq 0) { continue }
            if ($line[0] -eq '#') { if ($line.StartsWith('#Fields:')) { $fields = $line.Substring(8).Trim().Split(' '); if ($fields -contains 'Range' -or $fields -contains 'cs(Range)') { $sawRangeField = $true } }; continue }
            $linesScanned++
            if (-not $sawData) { $sawData = $true; if ($line.Length -ge 19) { $d0 = $line.Substring(0, 19); if ($d0 -match '^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$' -and (-not $earliestLogLine -or $d0 -lt $earliestLogLine)) { $earliestLogLine = $d0 } } }
            if (-not $RxPre.IsMatch($line)) { continue }
            $v = $line.Split(' '); $h = @{}
            for ($i = 0; $i -lt [Math]::Min($fields.Count, $v.Count); $i++) { $h[$fields[$i]] = $v[$i] }
            $url = $null
            if ($fields.Count -eq 0) {
                $nm = $RxNcsa.Match($line)
                if ($nm.Success) { $h['c-ip'] = $v[0]; $url = $nm.Groups[1].Value; $h['sc-status'] = $nm.Groups[2].Value; $h['sc-bytes'] = $nm.Groups[3].Value }
                else {
                    $cp = $line.Split(',')
                    if ($cp.Count -ge 15 -and $cp[10].Trim() -match '^\d{3}$') { $h['c-ip'] = $cp[0].Trim(); $h['time-taken'] = $cp[7].Trim(); $h['sc-bytes'] = $cp[9].Trim(); $h['sc-status'] = $cp[10].Trim(); $qq = $cp[14].Trim(); $url = $cp[13].Trim() + $(if ($qq -and $qq -ne '-') { '?' + $qq } else { '' }) }
                }
            }
            $when = "$($h['date']) $($h['time'])"
            if ($h['date'] -and $when -lt $SinceStr) { continue }
            if (-not $computerInLogs -and $h['s-computername'] -and $h['s-computername'] -ne '-') { $computerInLogs = [string]$h['s-computername'] }
            if ($null -eq $url) {
                $stem = if ($h.ContainsKey('cs-uri-stem')) { [string]$h['cs-uri-stem'] } elseif ($h.ContainsKey('cs-uri')) { [string]$h['cs-uri'] } else { $null }
                $q = [string]$h['cs-uri-query']
                $url = if ($null -ne $stem) { $stem + $(if ($q -and $q -ne '-') { '?' + $q } else { '' }) } else { $line }
            }
            $dec = $url; if ($url.IndexOf('%') -ge 0) { try { $dec = [uri]::UnescapeDataString($url) } catch { } }
            $both = $url + "`n" + $dec
            $ind = New-Object System.Collections.Generic.List[string]
            foreach ($k in $UrlIndicators.Keys) { if ($UrlIndicators[$k].IsMatch($both)) { [void]$ind.Add($k) } }
            $ua = [string]$h['cs(User-Agent)']
            if ($ua -and $RxUa.IsMatch($ua)) { [void]$ind.Add('ioc-user-agent') }
            $xff = @($h['X-Forwarded-For'], $h['cs(X-Forwarded-For)'], $h['cs(X-Real-IP)'], $h['cs(CF-Connecting-IP)'], $h['cs(True-Client-IP)']) | Where-Object { $_ -and $_ -ne '-' } | Select-Object -First 1
            $cip = [string]$h['c-ip']
            $src = if ($xff) { ([string]$xff).Split(',')[0].Trim('+', ' ') } else { $cip }
            if ($IocIpSet.Contains($src) -or $IocIpSet.Contains($cip)) { [void]$ind.Add('ioc-source-ip') }
            $st0 = [string]$h['sc-status']
            $isSn = $RxShortName.IsMatch($dec)
            if (($isSn -or $st0 -eq '206') -and $BleedEvents.Count -lt 20000) {
                $rg = if ($h.ContainsKey('Range')) { [string]$h['Range'] } elseif ($h.ContainsKey('cs(Range)')) { [string]$h['cs(Range)'] } else { '' }
                $rgBad = $false; $rgm = $RxBleedRange.Match($rg)
                if ($rgm.Success) { $a1 = [long]0; $a2 = [long]0; if ([long]::TryParse($rgm.Groups[1].Value, [ref]$a1) -and [long]::TryParse($rgm.Groups[2].Value, [ref]$a2) -and $a1 -gt $a2 -and $a2 -gt 0) { $rgBad = $true } }
                $w32 = [string]$h['sc-win32-status']
                if ($isSn) { [void]$bleedShortClients.Add([string]$src) }
                if ($isSn -or $w32 -eq '998' -or $rgBad -or $bleedShortClients.Contains([string]$src)) {
                    $bt = $null; try { $bt = [datetime]::ParseExact($when, 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal') } catch { }
                    $BleedEvents.Add([pscustomobject]@{ Time = $bt; TimeUtc = $when; Source = [string]$src; Status = $st0; SubStatus = [string]$h['sc-substatus']; Win32 = $w32; ShortName = $isSn; RangeSuspicious = $rgBad; Range = $rg; Url = $url; UserAgent = [string]$h['cs(User-Agent)']; LogFile = $ls.Name; Line = $n })
                    [void]$logFilesWithHits.Add($lf.FullName)
                }
            }
            if ($ind.Count -eq 0) { continue }
            $strong = @($ind | Where-Object { $StrongIndicators -contains $_ })
            $kind = if ($strong.Count -or ($ind.Contains('query-backslash-traversal') -and $ind.Count -gt 1)) { 'exploit' }
            elseif ($ind.Contains('readback')) { 'readback' }
            elseif ($ind.Contains('ioc-source-ip') -or $ind.Contains('ioc-user-agent') -or $ind.Contains('probe-path') -or $ind.Contains('ioc-infrastructure-in-url')) { 'ioc' }
            else { 'weak' }
            if ($kind -eq 'weak') { $weakCount++; if ($weakCount -gt 50) { continue } }
            $status = [string]$h['sc-status']; $tt = 0; [void][int]::TryParse([string]$h['time-taken'], [ref]$tt)
            $bytes = 0; [void][long]::TryParse([string]$h['sc-bytes'], [ref]$bytes)
            $tUtc = $null; try { $tUtc = [datetime]::ParseExact($when, 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal') } catch { }
            $artifact = $null; $outcome = $null; $pa = $null
            if ($kind -eq 'exploit') {
                $nu = Get-Norm $url
                try { $pa = Get-PayloadAnalysis $url $true } catch { $pa = [pscustomobject]@{ Types = @('unclassified'); Commands = @(); DecodedPowerShell = @(); Token = $null }; [void]$Errors.Add("Payload analysis failed for $($ls.Name) line $n : $($_.Exception.Message)") }
                $canRun = ($status -ne '404' -and $status -ne '400')
                if ($canRun) { foreach ($c in $CacheHits) { if ($c.Norm.Length -gt 20 -and $nu.Contains($c.Norm)) { $artifact = $c; break } } }
                if ($canRun -and -not $artifact -and $pa.Token) { foreach ($c in $CacheHits) { if ($c.Token -and $c.Token -eq $pa.Token) { $artifact = $c; break } } }
                if ($canRun -and -not $artifact -and $tUtc) {
                    foreach ($c in $CacheHits) { if ($c.CompiledTime -ge $tUtc.AddMilliseconds( - $tt).AddSeconds(-3) -and $c.CompiledTime -le $tUtc.AddSeconds(3)) { $artifact = $c; break } }
                }
                if ($artifact) { $outcome = 'EXECUTED'; $artifact.Requests++; $artifact.BytesReturned += $bytes }
                elseif ($status -eq '404') { $outcome = 'failed (404 target not found)' }
                elseif ($status -eq '400') { $outcome = 'rejected (400)' }
                elseif ($status -match '^(401|403|405|406|412|413|414|415|501)$') { $outcome = "blocked ($status)" }
                elseif (-not $status) { $outcome = 'UNCONFIRMED (status not recorded in this log format, no cache artifact)' }
                else { $outcome = "UNCONFIRMED (status $status, no cache artifact)" }
            } elseif ($kind -eq 'readback') { $outcome = if ($status -eq '200') { 'OUTPUT FILE RETURNED (200)' } else { "not returned ($status)" } }
            else { $outcome = "status $status" }
            [void]$logFilesWithHits.Add($lf.FullName)
            $LogHits.Add([pscustomobject]@{
                    Kind = $kind; Outcome = $outcome; TimeUtc = $when; Time = $tUtc; Source = $src; SourceIsForwarded = [bool]$xff; ClientIpField = $cip
                    Method = $h['cs-method']; Status = $status; ScBytes = $bytes; TimeTakenMs = $tt; UserAgent = $ua; Indicators = $ind.ToArray()
                    Token = $(if ($pa) { $pa.Token } else { $null }); PayloadTypes = $(if ($pa) { $pa.Types } else { @() }); Commands = $(if ($pa) { $pa.Commands } else { @() })
                    Artifact = $(if ($artifact) { $artifact.CompiledFile } else { $null }); Url = $url; LogFile = $ls.Name; Line = $n
                })
        }
    } catch { $logReadErrors++; [void]$Errors.Add("IIS log $($ls.Name): $($_.Exception.Message)") }
    finally { if ($sr) { $sr.Dispose() }; if ($za) { $za.Dispose() }; if ($fs) { $fs.Dispose() } }
}
$exploitHits = @($LogHits | Where-Object { $_.Kind -eq 'exploit' })
$executedHits = @($exploitHits | Where-Object { $_.Outcome -eq 'EXECUTED' })
$BleedShort = @($BleedEvents | Where-Object { $_.ShortName })
$BleedCorrelated = New-Object System.Collections.Generic.List[object]
foreach ($r in @($BleedEvents | Where-Object { $_.Status -eq '206' })) {
    $why = @()
    if ($r.Win32 -eq '998') { $why += '206 logged with Win32 status 998 (ERROR_NOACCESS)' }
    if ($r.RangeSuspicious) { $why += "Range header has the over-read shape ($($r.Range))" }
    if ($r.Time) { $pm = $BleedShort | Where-Object { $_.Source -eq $r.Source -and $_.Status -eq '404' -and $_.Time -and [Math]::Abs(($r.Time - $_.Time).TotalSeconds) -le 300 } | Select-Object -First 1; if ($pm) { $why += "same client requested short name $($pm.Url) (404, Win32 $($pm.Win32)) at $($pm.TimeUtc)" } }
    if ($why.Count) { $BleedCorrelated.Add([pscustomobject]@{ TimeUtc = $r.TimeUtc; Source = $r.Source; Url = $r.Url; Win32 = $r.Win32; Range = $r.Range; UserAgent = $r.UserAgent; Why = ($why -join '; '); LogFile = $r.LogFile; Line = $r.Line }) }
}
$snExisting = @($BleedShort | Where-Object { $_.Status -eq '404' -and $_.Win32 -eq '0' })
if ($BleedCorrelated.Count) { $bc0 = $BleedCorrelated[0]; Add-Finding 'high' 'iis2bleed-log' "$($BleedCorrelated.Count) 206 response(s) matching the IIS2Bleed over-read pattern" ("First: $($bc0.TimeUtc) from $($bc0.Source) $(Cut $bc0.Url 160): $($bc0.Why)") $null }
if ($BleedShort.Count) { Add-Finding 'review' 'iis2bleed-shortname-probe' "$($BleedShort.Count) request(s) for 8.3 short names" $(if ($snExisting.Count) { "$($snExisting.Count) hit a short name that exists (404, Win32 status 0), e.g. $(Cut $snExisting[0].Url 120) from $($snExisting[0].Source)" } else { 'None hit an existing short name (scanning only)' }) $null }
if (-not $sawRangeField -and $LogSources.Count) { [void]$Notes.Add('IIS logs do not record the Range request header, so the over-read request shape cannot be seen. Add a custom log field named Range (Request Header, Range) on each site.') }
$unconfirmedHits = @($exploitHits | Where-Object { $_.Outcome -like 'UNCONFIRMED*' })
$readbackOk = @($LogHits | Where-Object { $_.Kind -eq 'readback' -and $_.Status -eq '200' })
$iocHits = @($LogHits | Where-Object { $_.Kind -eq 'ioc' })
$allForwarded = ($exploitHits.Count -gt 0 -and @($exploitHits | Where-Object { -not $_.SourceIsForwarded }).Count -eq $exploitHits.Count -and @($exploitHits | Select-Object -ExpandProperty Source -Unique).Count -eq 1 -and $exploitHits[0].Source -match '^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|::1)')
if ($allForwarded) { [void]$Notes.Add("Every exploit request shows the same private address ($($exploitHits[0].Source)): a load balancer or proxy. The real source addresses are in that device's logs; IIS is not logging a forwarded-for header.") }

function Get-FileVer([string]$Path) {
    try { $vi = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path); foreach ($s in @($vi.FileVersion, $vi.ProductVersion)) { if ($s -and $s -match '(\d+\.\d+\.\d+\.\d+)') { return [version]$Matches[1] } } } catch { }
    return $null
}
$osBuild = 0
if ($Offline -or -not $IsWin) { $kv = Get-FileVer (JP $Sys32Dir @('ntoskrnl.exe')); if ($kv) { $osBuild = $kv.Build } }
else { try { $osBuild = [Environment]::OSVersion.Version.Build } catch { } }

function Test-FixedBuild($v) {
    if (-not $v) { return [pscustomobject]@{ Status = 'UNKNOWN'; Fixed = $null } }
    $fix = $null
    if ($v.Major -eq 4 -and $v.Minor -eq 8) { $fix = if ($v.Build -ge 10000) { '4.8.10011.0' } elseif ($v.Build -ge 9000) { '4.8.9366.0' } else { '4.8.4813.0' } }
    elseif ($v.Major -eq 4 -and ($v.Minor -eq 6 -or $v.Minor -eq 7)) { $fix = '4.7.4152.0' }
    elseif ($v.Major -eq 2 -and $v.Build -eq 50727) {
        if ($osBuild -gt 0 -and $osBuild -le 14393) { $fix = '2.0.50727.8990' } elseif ($osBuild -gt 0 -and $osBuild -le 17763) { $fix = '2.0.50727.9077' }
        else { if ($v.Revision -ge 9077 -and $v.Revision -lt 9192) { return [pscustomobject]@{ Status = 'UNKNOWN'; Fixed = '2.0.50727.9077 or .9192 (sources disagree for this OS)' } }; $fix = '2.0.50727.9192' }
    }
    if (-not $fix) { return [pscustomobject]@{ Status = 'UNKNOWN'; Fixed = $null } }
    return [pscustomobject]@{ Status = $(if ($v -ge [version]$fix) { 'PATCHED' } else { 'VULNERABLE' }); Fixed = $fix }
}

$Patch = [ordered]@{ Status = 'UNKNOWN'; OsBuild = $osBuild; Files = @(); LoadedInWorkers = @(); RestartPending = $null; PendingRebootFlags = @(); HotfixesFound = @(); LatestHotfix = $null; LastBootUtc = $null; OverrideSwitches = @(); LegacyPathHandlingSites = @(); Notes = @() }
$AllHotfixIds = @()
$v2PoolInUse = [bool](@($Iis.Pools | Where-Object { $_.ManagedRuntime -like 'v2*' }).Count)
$pf = New-Object System.Collections.Generic.List[object]
foreach ($d in $fwDirs) {
    $f = PJ $d.FullName 'System.Web.dll'
    if (-not (TP $f)) { continue }
    $v = Get-FileVer $f; $t = Test-FixedBuild $v
    $relevant = ($d.Name -like 'v4*') -or $v2PoolInUse
    $pf.Add([pscustomobject]@{ File = $f; Version = $(if ($v) { $v.ToString() } else { $null }); FixedBuild = $t.Fixed; Status = $t.Status; CountsTowardVerdict = $relevant })
}
foreach ($g in @('GAC_64', 'GAC_32')) {
    $gd = JP $WinDir @('Microsoft.NET', 'assembly', $g, 'System.Web')
    if (-not (TP $gd)) { continue }
    foreach ($vd in @(Get-ChildItem -LiteralPath $gd -Directory -ErrorAction SilentlyContinue)) {
        $f = PJ $vd.FullName 'System.Web.dll'
        if (-not (TP $f)) { continue }
        $v = Get-FileVer $f; $t = Test-FixedBuild $v
        $pf.Add([pscustomobject]@{ File = $f; Version = $(if ($v) { $v.ToString() } else { $null }); FixedBuild = $t.Fixed; Status = $t.Status; CountsTowardVerdict = $true })
    }
}
$Patch.Files = $pf.ToArray()
$Patch.ExploitTargetFolders = @(Get-ChildItem -LiteralPath (PJ $WinDir 'WinSxS') -Directory -Filter '*aspnet_webadmin*' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
$rel = @($pf | Where-Object { $_.CountsTowardVerdict })
if ($rel.Count -eq 0) { $Patch.Status = if ($pf.Count) { 'UNKNOWN' } else { 'NOT APPLICABLE (.NET Framework System.Web.dll not found)' } }
elseif (@($rel | Where-Object { $_.Status -eq 'VULNERABLE' }).Count) { $Patch.Status = 'VULNERABLE' }
elseif (@($rel | Where-Object { $_.Status -eq 'UNKNOWN' }).Count) { $Patch.Status = 'UNKNOWN' }
else { $Patch.Status = 'PATCHED' }

$sw = New-Object System.Collections.Generic.List[object]
foreach ($f in $configText.Keys) {
    foreach ($m in [regex]::Matches($configText[$f], '(?im)^.*(DoNotSanitizeCodeDomPragmaFileName|UseLegacySuspiciousPhysicalPathCheck).*$')) {
        $ln = $m.Value.Trim()
        $sw.Add([pscustomobject]@{ Where = $f; Switch = $m.Groups[1].Value; Enabled = [bool]($ln -match '(?i)=\s*true|value\s*=\s*"true"'); Line = (Cut $ln 240) })
    }
}
$ll = New-Object System.Collections.Generic.List[object]
foreach ($f in $siteConfigs) {
    $t = $configText[$f]; if (-not $t) { continue }
    $m = [regex]::Match($t, '(?is)<httpRuntime\b[^>]*?targetFramework\s*=\s*"([\d.]+)"')
    $tf = if ($m.Success) { $m.Groups[1].Value } else { $null }
    $legacy = $true; if ($tf) { try { $legacy = ([version]$tf -lt [version]'4.6.2') } catch { } }
    if ($legacy) { $ll.Add([pscustomobject]@{ Config = $f; HttpRuntimeTargetFramework = $(if ($tf) { $tf } else { '(not declared)' }) }) }
}
$Patch.LegacyPathHandlingSites = $ll.ToArray()

if ($IsWin -and -not $Offline) {
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $Patch.LastBootUtc = Fmt-Utc $os.LastBootUpTime.ToUniversalTime()
    } catch { }
    $flags = @()
    foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')) { try { if (TP $k) { $flags += $k } } catch { } }
    try { $pfr = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction Stop).PendingFileRenameOperations; if ($pfr) { $flags += 'PendingFileRenameOperations' } } catch { }
    $Patch.PendingRebootFlags = $flags
    try {
        $hf = @(Get-HotFix -ErrorAction Stop)
        $AllHotfixIds = @($hf | ForEach-Object { [string]$_.HotFixID })
        $Patch.HotfixesFound = @($hf | Where-Object { $PatchKbs -contains $_.HotFixID } | ForEach-Object { $_.HotFixID })
        $last = $hf | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
        if ($last) { $Patch.LatestHotfix = "$($last.HotFixID) installed $($last.InstalledOn.ToString('yyyy-MM-dd'))" }
    } catch { [void]$Skipped.Add('Installed hotfix list (Get-HotFix failed)') }
    $lw = New-Object System.Collections.Generic.List[object]
    foreach ($p in @(Get-Process -Name w3wp -ErrorAction SilentlyContinue)) {
        try {
            $mod = $p.Modules | Where-Object { $_.ModuleName -eq 'System.Web.dll' -or $_.ModuleName -eq 'System.Web.ni.dll' } | Select-Object -First 1
            if ($mod) {
                $mv = $null; if ($mod.FileVersionInfo.FileVersion -match '(\d+\.\d+\.\d+\.\d+)') { $mv = [version]$Matches[1] }
                $mt = Test-FixedBuild $mv
                $lw.Add([pscustomobject]@{ Pid = $p.Id; StartedUtc = Fmt-Utc $p.StartTime.ToUniversalTime(); LoadedSystemWeb = $(if ($mv) { $mv.ToString() } else { $null }); Status = $mt.Status })
            }
        } catch { }
    }
    $Patch.LoadedInWorkers = $lw.ToArray()
    $stale = @($lw | Where-Object { $_.Status -eq 'VULNERABLE' })
    $Patch.RestartPending = [bool]($Patch.Status -eq 'PATCHED' -and ($stale.Count -or $flags.Count))
    if ($Patch.Status -eq 'PATCHED' -and $stale.Count) { $Patch.Status = 'PATCHED ON DISK, VULNERABLE CODE STILL LOADED (restart required)' }
    foreach ($k in @('HKLM:\SOFTWARE\Microsoft\.NETFramework\AppContext', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\AppContext')) {
        try {
            if (TP $k) {
                $props = Get-ItemProperty -LiteralPath $k -ErrorAction Stop
                foreach ($pn in $props.PSObject.Properties) { if ($pn.Name -match 'DoNotSanitizeCodeDomPragmaFileName|UseLegacySuspiciousPhysicalPathCheck') { $sw.Add([pscustomobject]@{ Where = $k; Switch = $pn.Name; Enabled = ([string]$pn.Value -match '(?i)^(true|1)$'); Line = "$($pn.Name) = $($pn.Value)" }) } }
            }
        } catch { }
    }
} else { [void]$Skipped.Add('Live-only patch checks: loaded worker builds, pending reboot, hotfix list, AppContext registry switches') }
$Patch.OverrideSwitches = $sw.ToArray()
if (@($sw | Where-Object { $_.Enabled }).Count) { $Patch.Notes += 'A compatibility override that can disable a protection from the fix is ENABLED. Remove it.' }
$Bleed = [ordered]@{ Status = 'UNKNOWN'; Exposure = $null; OsBuild = $osBuild; Ubr = $null; Edition = $null; HttpSysVersion = $null; FixedBuild = $null; FixKb = $null; Http2Tls = $null; Http2Cleartext = $null; Http3 = $null; ProtocolsDisabled = $false; HttpsBindings = 0; ShortNameCreation = $null; TildeDeniedGlobally = $false; Sites = @(); ShortNameRequests = $BleedShort.Count; ShortNameHitsExisting = $snExisting.Count; OverReadResponses = $BleedCorrelated.ToArray(); BugChecks = @(); Notes = @() }
$hsv = Get-FileVer (JP $Sys32Dir @('drivers', 'http.sys')); if ($hsv) { $Bleed.HttpSysVersion = $hsv.ToString() }
$ubr = $null; $instType = $null
if ($IsWin -and -not $Offline) {
    try { $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop; if ($null -ne $cv.UBR) { $ubr = [int]$cv.UBR }; $instType = [string]$cv.InstallationType; if ($cv.CurrentBuildNumber) { $Bleed.OsBuild = [int]$cv.CurrentBuildNumber } } catch { }
    try { $hp = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction Stop; foreach ($nm in @('EnableHttp2Tls', 'EnableHttp2Cleartext', 'EnableHttp3')) { if ($null -ne $hp.$nm) { $Bleed[($nm -replace '^Enable', '')] = [int]$hp.$nm } } } catch { }
    try { $Bleed.ShortNameCreation = [int](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name NtfsDisable8dot3NameCreation -ErrorAction Stop).NtfsDisable8dot3NameCreation } catch { }
} elseif ($hsv) { $ubr = $hsv.Revision; $Bleed.OsBuild = $hsv.Build; $Bleed.Notes += 'Offline image: build and revision come from the image''s http.sys file version; HTTP/2, HTTP/3 and 8.3 registry settings were not read.' }
$Bleed.Ubr = $ubr; $Bleed.Edition = $instType
$bb = [int]$Bleed.OsBuild; $fixU = $null; $listed = $true
if ($bb -eq 26100) { if ($instType -like 'Server*') { $fixU = 34029; $Bleed.FixKb = 'KB5134635 (hotpatch KB5134633)' } elseif ($instType) { $fixU = 10248; $Bleed.FixKb = 'KB5135566 (hotpatch KB5135659)' } else { $fixU = -1; $Bleed.FixKb = 'KB5134635 (Server 2025) or KB5135566 (Windows 11)' } }
elseif ($bb -eq 26200 -or $bb -eq 26300) { $fixU = 10248; $Bleed.FixKb = 'KB5135566 (hotpatch KB5135659)' }
elseif ($bb -eq 28000) { $fixU = 3779; $Bleed.FixKb = 'KB5135564' }
elseif ($bb -eq 20348) { $fixU = 6016; $Bleed.FixKb = 'KB5133464' }
elseif ($bb -eq 17763) { $fixU = 9623; $Bleed.FixKb = 'KB5134640' }
elseif ($bb -eq 19044 -or $bb -eq 19045) { $fixU = 7940; $Bleed.FixKb = 'KB5134642' }
else { $listed = $false }
if ($fixU -gt 0) { $Bleed.FixedBuild = "$bb.$fixU" } elseif ($fixU -eq -1) { $Bleed.FixedBuild = "$bb.34029 (Server 2025) or $bb.10248 (Windows 11)" }
$bleedKbHit = @($AllHotfixIds | Where-Object { $BleedKbs -contains $_ })
if ($bleedKbHit.Count) { $Bleed.Status = 'PATCHED'; $Bleed.Notes += "Fix update installed: $($bleedKbHit -join ', ')." }
elseif (-not $bb) { $Bleed.Status = 'UNKNOWN (Windows build not determined)' }
elseif (-not $listed) { $Bleed.Status = if ($bb -lt 10240) { 'NOT AFFECTED (this Windows version has no HTTP/2 in http.sys)' } elseif ($bb -eq 14393) { 'NOT LISTED (Server 2016 serves HTTP/2 but no fix is listed for it)' } else { "UNKNOWN (build $bb is not in the vendor table)" } }
elseif ($null -eq $ubr) { $Bleed.Status = 'UNKNOWN (update revision not determined)' }
elseif ($fixU -eq -1) { $Bleed.Status = if ($ubr -ge 34029) { 'PATCHED' } elseif ($ubr -lt 10248) { 'VULNERABLE' } else { 'UNKNOWN (cannot tell Server 2025 from Windows 11 offline)' } }
elseif ($ubr -ge $fixU) { $Bleed.Status = 'PATCHED' } else { $Bleed.Status = 'VULNERABLE' }
$Bleed.HttpsBindings = @($Iis.Sites | ForEach-Object { $_.Bindings } | Where-Object { $_ -like 'https *' }).Count
$Bleed.ProtocolsDisabled = ($Bleed.Http2Tls -eq 0 -and $Bleed.Http2Cleartext -eq 0 -and $Bleed.Http3 -ne 1)
$Bleed.TildeDeniedGlobally = [bool]($ahText -and $ahText -match '(?is)<denyUrlSequences>.*?<add\s+sequence\s*=\s*"~"')
$fso = $null; if ($IsWin) { try { $fso = New-Object -ComObject Scripting.FileSystemObject } catch { } }
$bleedRows = New-Object System.Collections.Generic.List[object]
foreach ($wr in $Iis.WebRoots) {
    $wc = PJ $wr 'web.config'; if (-not (TP $wc)) { continue }
    $txt = $configText[$wc]; if ($null -eq $txt) { $txt = Read-Text $wc }
    $sn = $null
    if ($fso) { try { $s83 = [string]$fso.GetFile($wc).ShortName; if ($s83 -and $s83 -ine 'web.config') { $sn = $s83 } elseif ($s83) { $sn = '' } } catch { } }
    $mk = [bool]($txt -and $txt -match '(?is)<machineKey\b[^>]*\b(validationKey|decryptionKey)\s*=\s*"(?!AutoGenerate)[0-9A-Fa-f]{16,}')
    $ram = [bool]($txt -and $txt -match '(?i)runAllManagedModulesForAllRequests\s*=\s*"true"')
    $tl = $Bleed.TildeDeniedGlobally -or [bool]($txt -and $txt -match '(?is)<denyUrlSequences>.*?<add\s+sequence\s*=\s*"~"')
    $route = if ($ram -or $tl) { 'closed' } elseif ($null -eq $sn) { 'UNKNOWN' } elseif ($sn) { 'OPEN' } else { 'closed' }
    $bleedRows.Add([pscustomobject]@{ WebRoot = $wr; WebConfigShortName = $(if ($null -eq $sn) { 'not checked' } elseif ($sn) { $sn } else { 'none' }); ExplicitMachineKey = $mk; RunAllManagedModules = $ram; TildeDenied = $tl; LeakRoute = $route })
}
$Bleed.Sites = $bleedRows.ToArray()
$bleedOpen = @($bleedRows | Where-Object { $_.LeakRoute -eq 'OPEN' })
$bleedOpenKey = @($bleedOpen | Where-Object { $_.ExplicitMachineKey })
$bleedFixed = ($Bleed.Status -eq 'PATCHED' -or $Bleed.Status -like 'NOT AFFECTED*')
$Bleed.Exposure = if ($bleedFixed) { 'Not exposed: fixed build or not affected' } elseif ($Bleed.ProtocolsDisabled) { 'Mitigated: HTTP/2 and HTTP/3 are disabled in http.sys (takes effect after a reboot)' } elseif ($bleedOpen.Count) { "EXPOSED: web.config short-name route open on $($bleedOpen.Count) site root(s), $($bleedOpenKey.Count) with an explicit machineKey (code execution)" } elseif (@($bleedRows | Where-Object { $_.LeakRoute -eq 'UNKNOWN' }).Count) { 'POSSIBLY EXPOSED: over-read reachable; 8.3 short names could not be checked' } else { 'Over-read reachable over HTTP/2 or HTTP/3; no open web.config short-name route found' }
if (-not $fso -and $bleedRows.Count) { $Bleed.Notes += '8.3 short names were not checked (Scripting.FileSystemObject unavailable). Run dir /x in each site root.' }
$Bleed.Notes += 'Fixed builds come from vendor reporting of Microsoft''s data; confirm against MSRC. Patch-diff reporting says the fix sits behind a feature flag whose default could not be confirmed.'

function Test-FileIoc($File, [string]$Category, [bool]$HashIt) {
    if (-not $HashIt -or $File.Length -gt 100MB) { return $false }
    $hx = Get-Sha256 $File.FullName
    if ($hx -and $IocHashes.ContainsKey($hx.ToLowerInvariant())) { Add-Finding 'high' $Category $File.FullName ("Known-bad SHA-256 ($($IocHashes[$hx.ToLowerInvariant()])): $hx") $File.LastWriteTimeUtc; [void]$SuspectFiles.Add($File.FullName); return $true }
    return $false
}
$aspNetPageCount = 0; $recentWebScripts = 0; $recentBins = 0
if (-not $SkipHunt) {
    $roots = @($Iis.WebRoots | Sort-Object Length)
    $scanRoots = @(); foreach ($r in $roots) { $rr = $r.TrimEnd('\', '/') + $Sep; if (-not @($scanRoots | Where-Object { $rr.StartsWith($_.TrimEnd('\', '/') + $Sep, [StringComparison]::OrdinalIgnoreCase) }).Count) { $scanRoots += $r } }
    $bodyScans = 0; $hashScans = 0
    foreach ($r in $scanRoots) {
        $rt = $r.TrimEnd('\', '/')
        if ($rt -match '^[A-Za-z]:$' -or $rt -ieq $WinDir.TrimEnd('\', '/') -or $rt -ieq $Root.TrimEnd('\', '/')) { [void]$Notes.Add("Web root $r is a drive root or the Windows folder; it was not walked for the hunt."); continue }
        $e = New-Object System.Collections.Generic.List[string]
        Get-FilesSafe $r '*' $e | ForEach-Object {
            $f = $_; $ext = $f.Extension.ToLowerInvariant()
            if ($AspNetPageExts -contains $ext) { $aspNetPageCount++ }
            if ($RxWebName.IsMatch($f.Name)) { Add-Finding 'high' 'webroot-ioc-name' $f.FullName 'File name matches a reported NemesIIS webshell or staging file' $f.LastWriteTimeUtc; [void]$SuspectFiles.Add($f.FullName) }
            $isScript = ($ScriptExts -contains $ext)
            $recent = ($f.CreationTimeUtc -ge $SinceUtc -or $f.LastWriteTimeUtc -ge $SinceUtc)
            if ($isScript -and $recent) {
                $recentWebScripts++
                $sev = 'review'; $why = 'Script file created or modified inside the window'
                if ($bodyScans -lt 500 -and $f.Length -lt 1MB) { $bodyScans++; $body = Read-Text $f.FullName; if ($body -and $RxWebshellBody.IsMatch($body)) { $sev = 'high'; $why = 'Script file created or modified inside the window AND contains command-execution code'; [void]$SuspectFiles.Add($f.FullName) } }
                if ($hashScans -lt 200) { $hashScans++; [void](Test-FileIoc $f 'webroot-ioc-hash' $true) }
                if ($sev -eq 'high' -or $recentWebScripts -le 200) { Add-Finding $sev 'webroot-recent-script' $f.FullName ("$why (created $(Fmt-Utc $f.CreationTimeUtc), modified $(Fmt-Utc $f.LastWriteTimeUtc), $($f.Length) bytes)") $f.LastWriteTimeUtc }
            } elseif ($f.Name -ieq 'web.config' -and $f.LastWriteTimeUtc -ge $SinceUtc) {
                Add-Finding 'review' 'webroot-config-changed' $f.FullName 'web.config modified inside the window (check handlers, modules, machineKey)' $f.LastWriteTimeUtc
            } elseif ($ext -eq '.dll' -and $recent -and $f.DirectoryName -match '[\\/]bin$') {
                $recentBins++; if ($recentBins -le 100) { Add-Finding 'review' 'webroot-recent-binary' $f.FullName "Assembly in a site bin folder created or modified inside the window; a managed IIS module or handler loads from here ($($f.Length) bytes)" $f.LastWriteTimeUtc }
            }
        }
        foreach ($x in $e) { [void]$Errors.Add("Web root $r : $x") }
    }
    if ($recentWebScripts -gt 200) { [void]$Notes.Add("$recentWebScripts script files changed inside the window in web roots; only the first 200 are listed (a deployment?).") }

    $winTemp = PJ $WinDir 'Temp'
    $dropDirs = New-Object System.Collections.Generic.List[string]
    if (TP $winTemp) {
        [void]$dropDirs.Add($winTemp)
        foreach ($d1 in @(Get-ChildItem -LiteralPath $winTemp -Directory -Force -ErrorAction SilentlyContinue)) {
            if (-not ($d1.Attributes -band [IO.FileAttributes]::ReparsePoint)) { [void]$dropDirs.Add($d1.FullName) }
            if ($d1.Name -ieq 'EdgeComponentStaging') { Add-Finding 'high' 'drop-folder' $d1.FullName 'Staging folder of the reported Python backdoor' $d1.LastWriteTimeUtc }
        }
    }
    foreach ($x in @($ProgramDataDir, (PJ $UsersDir 'Public'), (PJ $ProgramDataDir 'netsvc'))) { if (TP $x) { [void]$dropDirs.Add($x) } }
    foreach ($u in $UserDirs) { $ut = JP $u.FullName @('AppData', 'Local', 'Temp'); if (TP $ut) { [void]$dropDirs.Add($ut) } }
    if (TP (PJ $ProgramDataDir 'netsvc')) { Add-Finding 'high' 'drop-folder' (PJ $ProgramDataDir 'netsvc') 'Reported cryptominer folder' $null }
    $hashBudget = 150
    foreach ($dd in $dropDirs) {
        foreach ($f in @(Get-ChildItem -LiteralPath $dd -File -Force -ErrorAction SilentlyContinue)) {
            $inTemp = ($dd.StartsWith($winTemp, [StringComparison]::OrdinalIgnoreCase) -or $dd -match '[\\/]AppData[\\/]Local[\\/]Temp$')
            $recent = ($f.CreationTimeUtc -ge $SinceUtc -or $f.LastWriteTimeUtc -ge $SinceUtc)
            if ($RxDropHigh.IsMatch($f.Name) -and ($inTemp -or $f.Name -notmatch '^(zoom|svchost)\.exe$')) {
                $hx = Get-Sha256 $f.FullName
                Add-Finding 'high' 'dropped-file-name' $f.FullName ("Name matches a reported NemesIIS tool or output file ($($f.Length) bytes, created $(Fmt-Utc $f.CreationTimeUtc), SHA-256 $hx)") $f.LastWriteTimeUtc
                [void]$SuspectFiles.Add($f.FullName)
                if ($hx -and $IocHashes.ContainsKey($hx.ToLowerInvariant())) { Add-Finding 'high' 'dropped-file-hash' $f.FullName ("Known-bad SHA-256 ($($IocHashes[$hx.ToLowerInvariant()]))") $f.LastWriteTimeUtc }
            } elseif ($RxDropReview.IsMatch($f.Name) -and $inTemp -and $recent) {
                Add-Finding 'review' 'dropped-file-name' $f.FullName 'Name matches a low-confidence NemesIIS output-file pattern' $f.LastWriteTimeUtc
            } elseif ($recent -and $RxExecExt.IsMatch($f.Name)) {
                $bad = $false; if ($hashBudget -gt 0) { $hashBudget--; $bad = Test-FileIoc $f 'dropped-file-hash' $true }
                if (-not $bad) { Add-Finding 'review' 'recent-executable' $f.FullName ("Executable or script created inside the window in a drop location ($($f.Length) bytes)") $f.LastWriteTimeUtc }
            }
        }
    }
    $sys32 = $Sys32Dir
    foreach ($f in @(Get-ChildItem -LiteralPath $sys32 -File -Filter 'svchost.*' -Force -ErrorAction SilentlyContinue)) {
        if ($f.Name -match '^svchost\.[A-Za-z0-9]{5}$') { Add-Finding 'high' 'dropped-file-name' $f.FullName 'Matches the reported Mallox ransomware executable naming' $f.LastWriteTimeUtc; [void]$SuspectFiles.Add($f.FullName) }
    }
    $startups = @((JP $ProgramDataDir @('Microsoft', 'Windows', 'Start Menu', 'Programs', 'StartUp')))
    foreach ($u in $UserDirs) {
        $startups += (JP $u.FullName @('AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup'))
        $ecs = JP $u.FullName @('AppData', 'Local', 'Temp', 'EdgeComponentStaging'); if (TP $ecs) { Add-Finding 'high' 'drop-folder' $ecs 'Staging folder of the reported Python backdoor' $null }
    }
    foreach ($sd in $startups) {
        if (-not (TP $sd)) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $sd -File -Force -ErrorAction SilentlyContinue)) {
            if ($RxStartupHigh.IsMatch($f.Name)) { Add-Finding 'high' 'persistence-startup' $f.FullName 'Startup item name matches reported persistence' $f.LastWriteTimeUtc; [void]$SuspectFiles.Add($f.FullName) }
            elseif ($f.Name -ne 'desktop.ini' -and $f.CreationTimeUtc -ge $SinceUtc) { Add-Finding 'review' 'persistence-startup' $f.FullName 'Startup item created inside the window' $f.CreationTimeUtc }
        }
    }
    $tasksDir = JP $Sys32Dir @('Tasks')
    if (TP $tasksDir) {
        $e = New-Object System.Collections.Generic.List[string]
        foreach ($f in @(Get-FilesSafe $tasksDir '*' $e)) {
            $hi = $RxTaskHigh.IsMatch($f.Name); $rv = $RxTaskReview.IsMatch($f.Name); $recent = ($f.CreationTimeUtc -ge $SinceUtc)
            if (-not ($hi -or $rv -or $recent)) { continue }
            $x = Read-Text $f.FullName; $cmd = ''
            if ($x) { $mc = [regex]::Match($x, '(?is)<Command>(.*?)</Command>'); $ma = [regex]::Match($x, '(?is)<Arguments>(.*?)</Arguments>'); $cmd = ([System.Net.WebUtility]::HtmlDecode($mc.Groups[1].Value + ' ' + $ma.Groups[1].Value)).Trim() }
            $cmdBad = [bool]($cmd -and ($RxTaskCmd.IsMatch($cmd) -or $RxCmdIoc.IsMatch($cmd)))
            if ($hi) { Add-Finding 'high' 'persistence-task' $f.FullName ("Task name matches reported persistence. Runs: " + (Cut $cmd 300)) $f.CreationTimeUtc }
            elseif ($recent -and $cmdBad) { Add-Finding 'high' 'persistence-task' $f.FullName ("Task created inside the window with a suspicious command: " + (Cut $cmd 300)) $f.CreationTimeUtc }
            else { Add-Finding 'review' 'persistence-task' $f.FullName ("Task " + $(if ($recent) { 'created inside the window' } else { 'name is a low-confidence match' }) + ". Runs: " + (Cut $cmd 300)) $f.CreationTimeUtc }
        }
        if ($e.Count) { [void]$Notes.Add("Some scheduled task folders could not be read ($($e.Count) errors).") }
    }
    if ($ahText) {
        $gm = [regex]::Match($ahText, '(?is)<globalModules>(.*?)</globalModules>')
        if ($gm.Success) {
            foreach ($am in [regex]::Matches($gm.Groups[1].Value, '(?is)<add\b[^>]*>')) {
                $mname = [regex]::Match($am.Value, '(?i)\bname\s*=\s*"([^"]*)"').Groups[1].Value
                $mimg = [regex]::Match($am.Value, '(?i)\bimage\s*=\s*"([^"]*)"').Groups[1].Value
                if (-not $mimg) { continue }
                $mstd = $mimg -match '(?i)\\(System32|SysWOW64)\\inetsrv\\|\\Microsoft\.NET\\Framework|\\Program Files( \(x86\))?\\(IIS|IIS Express|Microsoft|Common Files\\Microsoft Shared)\\'
                $mpath = Resolve-TargetPath $mimg
                if (-not $mpath -or -not (TP $mpath)) { if (-not $mstd) { Add-Finding 'review' 'iis-native-module' $mname "Global IIS module image not found: $mimg" $null }; continue }
                $mfi = Get-Item -LiteralPath $mpath -Force -ErrorAction SilentlyContinue
                $mrecent = [bool]($mfi -and ($mfi.CreationTimeUtc -ge $SinceUtc -or $mfi.LastWriteTimeUtc -ge $SinceUtc))
                $msigner = $null; try { $msig = Get-AuthenticodeSignature -LiteralPath $mpath -ErrorAction Stop; if ($msig.Status -eq 'Valid' -and $msig.SignerCertificate) { $msigner = $msig.SignerCertificate.Subject } } catch { }
                $mms = [bool]($msigner -and $msigner -match 'O=Microsoft Corporation')
                if ($mrecent -and -not $mms) { Add-Finding 'high' 'iis-native-module' $mname "Global IIS module added or changed inside the window and not Microsoft-signed: $mimg" $mfi.LastWriteTimeUtc; [void]$SuspectFiles.Add($mpath) }
                elseif (-not $mstd -and -not $mms) { Add-Finding 'review' 'iis-native-module' $mname ("Global IIS module outside the standard IIS folders, " + $(if ($msigner) { "signed by $msigner" } else { 'unsigned or signature not verifiable here' }) + ": $mimg") $null }
            }
        }
        $ahFi = Get-Item -LiteralPath $ahPath -Force -ErrorAction SilentlyContinue
        if ($ahFi -and $ahFi.LastWriteTimeUtc -ge $SinceUtc) { Add-Finding 'review' 'iis-config-changed' $ahPath 'applicationHost.config modified inside the window (check globalModules, modules and handlers)' $ahFi.LastWriteTimeUtc }
    }
    if ($IsWin -and -not $Offline) {
        foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run')) {
            try {
                if (-not (TP $k)) { continue }
                $props = Get-ItemProperty -LiteralPath $k -ErrorAction Stop
                foreach ($pn in $props.PSObject.Properties) {
                    if ($pn.Name -like 'PS*') { continue }
                    $val = [string]$pn.Value
                    if ($pn.Name -ieq 'WinComponent') { Add-Finding 'high' 'persistence-runkey' "$k\$($pn.Name)" ("Run value name matches reported persistence: " + (Cut $val 300)) $null }
                    elseif ($RxTaskCmd.IsMatch($val) -or $RxCmdIoc.IsMatch($val)) { Add-Finding 'review' 'persistence-runkey' "$k\$($pn.Name)" ("Run value points at a drop location: " + (Cut $val 300)) $null }
                }
            } catch { }
        }
        $isDc = $false
        try { $isDc = ((Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).DomainRole -ge 4) } catch { }
        if ($isDc) { [void]$Skipped.Add('Local account check (this is a domain controller; review domain accounts named svc_iis* in Active Directory)') }
        else {
            try {
                $comp = [ADSI]"WinNT://$env:COMPUTERNAME,computer"
                foreach ($c in $comp.Children) { if ($c.SchemaClassName -eq 'User' -and [string]$c.Name -like 'svc_iis*') { Add-Finding 'high' 'persistence-account' ([string]$c.Name) 'Local account name matches the reported backdoor account pattern svc_iis*' $null } }
            } catch { [void]$Skipped.Add('Local account enumeration failed') }
        }
        try {
            $ex = @(); $mp = Get-MpPreference -ErrorAction Stop; if ($mp.ExclusionPath) { $ex = @($mp.ExclusionPath) }
            foreach ($x in $ex) {
                if ($x -match '(?i)netsvc') { Add-Finding 'high' 'defender-exclusion' $x 'Defender exclusion for the reported cryptominer folder' $null }
                elseif ($x -match '(?i)^[a-z]:\\(Windows\\Temp|ProgramData|Users\\Public|inetpub)\\?$') { Add-Finding 'review' 'defender-exclusion' $x 'Broad Defender exclusion on a drop location' $null }
            }
        } catch { [void]$Skipped.Add('Defender exclusions (Get-MpPreference not available)') }
    } else { [void]$Skipped.Add('Live-only hunt checks: Run keys, local accounts, Defender exclusions') }
} else { [void]$Skipped.Add('Post-exploitation hunt (-SkipHunt)') }

$Ev = [ordered]@{ ViewStateFailures = 0; ViewStateFirstUtc = $null; ViewStateLastUtc = $null; Coverage = @(); WorkerChildren = @(); CompilerRuns = 0; CompilerFirstUtc = $null; CompilerLastUtc = $null; WebadminReads = 0; AccountsCreated = @(); TasksCreated = @(); PowerShellMatches = @(); AspNetEvents = @() }
function Get-Events([string]$LogName, [string]$EvtxName, [string]$XPath, [int]$Max) {
    $out = New-Object System.Collections.Generic.List[object]
    if (-not @($Ev.Coverage | Where-Object { $_.Log -eq $LogName -and $_.Present }).Count) { return @() }
    try {
        if ($Offline) {
            $p = JP $Sys32Dir @('winevt', 'Logs', $EvtxName)
            if (-not (TP $p)) { return @() }
            $evs = Get-WinEvent -Path $p -FilterXPath $XPath -MaxEvents $Max -ErrorAction Stop
        } else { $evs = Get-WinEvent -LogName $LogName -FilterXPath $XPath -MaxEvents $Max -ErrorAction Stop }
        foreach ($ev in $evs) {
            $d = @{}
            try { $x = [xml]$ev.ToXml(); foreach ($n in $x.Event.EventData.Data) { if ($n.Name) { $d[$n.Name] = [string]$n.'#text' } } } catch { }
            $out.Add([pscustomobject]@{ Time = $ev.TimeCreated.ToUniversalTime(); Id = $ev.Id; Data = $d; Message = $null; Event = $ev })
        }
    } catch {
        if ("$($_.FullyQualifiedErrorId) $($_.Exception.Message)" -notmatch 'NoMatchingEventsFound|No events were found') { [void]$Errors.Add("Event log $LogName : $($_.Exception.Message)") }
    }
    return $out.ToArray()
}
function Get-LogCoverage([string]$LogName, [string]$EvtxName) {
    try {
        if ($Offline) { $p = JP $Sys32Dir @('winevt', 'Logs', $EvtxName); if (-not (TP $p)) { return [pscustomobject]@{ Log = $LogName; Present = $false; OldestUtc = $null; CoversWindow = $false } }; $o = Get-WinEvent -Path $p -Oldest -MaxEvents 1 -ErrorAction Stop }
        else { $o = Get-WinEvent -LogName $LogName -Oldest -MaxEvents 1 -ErrorAction Stop }
        $ot = $o.TimeCreated.ToUniversalTime()
        return [pscustomobject]@{ Log = $LogName; Present = $true; OldestUtc = (Fmt-Utc $ot); CoversWindow = ($ot -le $SinceUtc) }
    } catch { return [pscustomobject]@{ Log = $LogName; Present = $false; OldestUtc = $null; CoversWindow = $false } }
}
if (-not $SkipEventLogs -and $IsWin) {
    $ts = $SinceUtc.ToString('yyyy-MM-ddTHH:mm:ss.000Z')
    $tf = "TimeCreated[@SystemTime>='$ts']"
    $Ev.Coverage = @((Get-LogCoverage 'Security' 'Security.evtx'), (Get-LogCoverage 'Microsoft-Windows-Sysmon/Operational' 'Microsoft-Windows-Sysmon%4Operational.evtx'), (Get-LogCoverage 'Microsoft-Windows-PowerShell/Operational' 'Microsoft-Windows-PowerShell%4Operational.evtx'), (Get-LogCoverage 'Application' 'Application.evtx'), (Get-LogCoverage 'System' 'System.evtx'))
    $children = New-Object System.Collections.Generic.List[object]
    $compTimes = New-Object System.Collections.Generic.List[datetime]
    $procEvents = New-Object System.Collections.Generic.List[object]
    $hasParentField = ($osBuild -eq 0 -or $osBuild -ge 14393)
    $sd = if ($Offline) { $OfflineSystemDrive.Substring(0, 1).ToUpperInvariant() + ':' } else { $env:SystemDrive }
    $w1 = "$sd\Windows\System32\inetsrv\w3wp.exe"; $w2 = "$sd\Windows\SysWOW64\inetsrv\w3wp.exe"
    $raw4688 = @()
    if ($hasParentField) { $raw4688 = @(Get-Events 'Security' 'Security.evtx' "*[System[(EventID=4688) and $tf] and EventData[Data[@Name='ParentProcessName']='$w1' or Data[@Name='ParentProcessName']='$w2']]" 20000) }
    if (-not $hasParentField) { $raw4688 = @(); [void]$Notes.Add('This Windows version does not record the parent process in Security 4688 events, so IIS worker child processes can only be found through Sysmon.') }
    elseif ($raw4688.Count -ge 20000) { [void]$Notes.Add('More than 20,000 process events with w3wp.exe as parent; only the newest 20,000 were read.') }
    elseif ($raw4688.Count -eq 0) { $raw4688 = @(Get-Events 'Security' 'Security.evtx' "*[System[(EventID=4688) and $tf]]" 60000); if ($raw4688.Count -ge 60000) { [void]$Notes.Add('Security 4688 scan was limited to the newest 60,000 process events; older ones in the window were not read.') } }
    $rawSysmon = @(Get-Events 'Microsoft-Windows-Sysmon/Operational' 'Microsoft-Windows-Sysmon%4Operational.evtx' "*[System[(EventID=1) and $tf] and EventData[Data[@Name='ParentImage']='$w1' or Data[@Name='ParentImage']='$w2']]" 20000)
    if ($rawSysmon.Count -eq 0) { $rawSysmon = @(Get-Events 'Microsoft-Windows-Sysmon/Operational' 'Microsoft-Windows-Sysmon%4Operational.evtx' "*[System[(EventID=1) and $tf]]" 60000); if ($rawSysmon.Count -ge 60000) { [void]$Notes.Add('Sysmon process scan was limited to the newest 60,000 events; older ones in the window were not read.') } }
    foreach ($e in $raw4688) {
        $par = [string]$e.Data['ParentProcessName']; if ($par -notmatch '(?i)\\w3wp\.exe$') { continue }
        $procEvents.Add([pscustomobject]@{ Time = $e.Time; Source = 'Security 4688'; Image = [string]$e.Data['NewProcessName']; CommandLine = [string]$e.Data['CommandLine']; User = [string]$e.Data['SubjectUserName'] })
    }
    foreach ($e in $rawSysmon) {
        $par = [string]$e.Data['ParentImage']; if ($par -notmatch '(?i)\\w3wp\.exe$') { continue }
        $procEvents.Add([pscustomobject]@{ Time = $e.Time; Source = 'Sysmon 1'; Image = [string]$e.Data['Image']; CommandLine = [string]$e.Data['CommandLine']; User = [string]$e.Data['User'] })
    }
    foreach ($p in $procEvents) {
        $leaf = ([string]$p.Image -split '[\\/]')[-1].ToLowerInvariant()
        if ($CompilerChildren -contains $leaf) { [void]$compTimes.Add($p.Time); continue }
        if ($SuspiciousChildren -notcontains $leaf) { continue }
        $cl = $p.CommandLine
        $sev = 'review'
        if ($cl -and ($RxCmdIoc.IsMatch($cl) -or $RxRecon.IsMatch($cl))) { $sev = 'high' }
        elseif ($ShellChildren -notcontains $leaf) { $sev = 'high' }
        $children.Add([pscustomobject]@{ TimeUtc = (Fmt-Utc $p.Time); Source = $p.Source; Image = $p.Image; CommandLine = (Cut $cl 600); User = $p.User; Severity = $sev })
    }
    $Ev.WorkerChildren = @($children | Sort-Object TimeUtc)
    $Ev.CompilerRuns = $compTimes.Count
    if ($compTimes.Count) { $srt = @($compTimes | Sort-Object); $Ev.CompilerFirstUtc = Fmt-Utc $srt[0]; $Ev.CompilerLastUtc = Fmt-Utc $srt[-1] }
    $hiKids = @($children | Where-Object { $_.Severity -eq 'high' })
    if ($hiKids.Count) { Add-Finding 'high' 'eventlog-worker-child' "$($hiKids.Count) process(es) started by w3wp.exe" ("First: $($hiKids[0].TimeUtc) " + (Cut ($hiKids[0].Image + ' ' + $hiKids[0].CommandLine) 300)) $null }
    $rvKids = @($children | Where-Object { $_.Severity -eq 'review' })
    if ($rvKids.Count) { Add-Finding 'review' 'eventlog-worker-child' "$($rvKids.Count) shell process(es) started by w3wp.exe with no known-bad command line" 'Compare with what this application normally runs' $null }
    $reads = @(Get-Events 'Security' 'Security.evtx' "*[System[(EventID=4663) and $tf] and EventData[Data[@Name='ProcessName']='$w1' or Data[@Name='ProcessName']='$w2']]" 20000 | Where-Object { [string]$_.Data['ObjectName'] -match '(?i)aspnet_webadmin' -and [string]$_.Data['ProcessName'] -match '(?i)\\w3wp\.exe$' })
    $Ev.WebadminReads = $reads.Count
    if ($reads.Count) { Add-Finding 'high' 'eventlog-webadmin-read' "$($reads.Count) read(s) of the WinSxS aspnet_webadmin page by w3wp.exe" ("First: " + (Fmt-Utc ($reads | Sort-Object Time | Select-Object -First 1).Time)) $null }
    $Ev.AccountsCreated = @(Get-Events 'Security' 'Security.evtx' "*[System[(EventID=4720) and $tf]]" 500 | ForEach-Object { [pscustomobject]@{ TimeUtc = (Fmt-Utc $_.Time); Account = [string]$_.Data['TargetUserName']; By = [string]$_.Data['SubjectUserName'] } })
    foreach ($a in $Ev.AccountsCreated) { Add-Finding $(if ($a.Account -like 'svc_iis*') { 'high' } else { 'review' }) 'eventlog-account-created' $a.Account "Local account created by $($a.By)" $null }
    $Ev.TasksCreated = @(Get-Events 'Security' 'Security.evtx' "*[System[(EventID=4698) and $tf]]" 500 | ForEach-Object { [pscustomobject]@{ TimeUtc = (Fmt-Utc $_.Time); Task = [string]$_.Data['TaskName']; By = [string]$_.Data['SubjectUserName'] } })
    foreach ($t in $Ev.TasksCreated) { $leaf = ([string]$t.Task -split '\\')[-1]; if ($RxTaskHigh.IsMatch($leaf)) { Add-Finding 'high' 'eventlog-task-created' $t.Task "Scheduled task created by $($t.By); name matches reported persistence" $null } }
    $psm = New-Object System.Collections.Generic.List[object]
    $sbEvents = @(Get-Events 'Microsoft-Windows-PowerShell/Operational' 'Microsoft-Windows-PowerShell%4Operational.evtx' "*[System[(EventID=4104) and $tf]]" 20000)
    $ownIds = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($e in $sbEvents) { $sb = [string]$e.Data['ScriptBlockText']; if ($sb -and ($sb.Contains($ToolName) -or $sb.Contains('IocSourceIps') -or $sb.Contains('RxCmdIoc'))) { [void]$ownIds.Add([string]$e.Data['ScriptBlockId']) } }
    foreach ($e in $sbEvents) {
        $sb = [string]$e.Data['ScriptBlockText']; if (-not $sb) { continue }
        if ($ownIds.Contains([string]$e.Data['ScriptBlockId']) -or [string]$e.Data['Path'] -match 'NemesIIS') { continue }
        $m = $RxCmdIoc.Match($sb); if ($m.Success) { $psm.Add([pscustomobject]@{ TimeUtc = (Fmt-Utc $e.Time); Matched = $m.Value; Excerpt = (Cut ($sb -replace '\s+', ' ') 300) }) }
    }
    $Ev.PowerShellMatches = $psm.ToArray()
    if ($psm.Count) { Add-Finding 'high' 'eventlog-powershell' "$($psm.Count) PowerShell script block(s) reference NemesIIS tooling or infrastructure" ("First: $($psm[0].TimeUtc) matched '$($psm[0].Matched)'") $null }
    $ae = New-Object System.Collections.Generic.List[object]
    $vsTimes = New-Object System.Collections.Generic.List[datetime]
    foreach ($e in @(Get-Events 'Application' 'Application.evtx' "*[System[Provider[@Name='ASP.NET 4.0.30319.0'] and $tf]]" 5000)) {
        if ($e.Id -eq 1316) { [void]$vsTimes.Add($e.Time) }
        $msg = $null; try { $msg = $e.Event.ToXml() } catch { }
        if ($msg -and $msg -match '(?i)aspnet_webadmin|WinSxS|Shared Sub New|#ExternalSource') { $ae.Add([pscustomobject]@{ TimeUtc = (Fmt-Utc $e.Time); Id = $e.Id }) }
    }
    $Ev.AspNetEvents = $ae.ToArray()
    $Ev.ViewStateFailures = $vsTimes.Count
    if ($vsTimes.Count) { $vss = @($vsTimes | Sort-Object); $Ev.ViewStateFirstUtc = Fmt-Utc $vss[0]; $Ev.ViewStateLastUtc = Fmt-Utc $vss[-1] }
    $bcl = New-Object System.Collections.Generic.List[object]
    foreach ($e in @(Get-Events 'System' 'System.evtx' "*[System[Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] and (EventID=1001) and $tf]]" 500)) {
        $bx = $null; try { $bx = $e.Event.ToXml() } catch { }
        $bm = if ($bx) { [regex]::Match($bx, '(?i)0x0000003b|0x0000012e') } else { $null }
        if ($bm -and $bm.Success) { $bcl.Add([pscustomobject]@{ TimeUtc = (Fmt-Utc $e.Time); BugCheck = $bm.Value.ToLowerInvariant() }) }
    }
    $Bleed.BugChecks = $bcl.ToArray()
    if ($bcl.Count) { Add-Finding $(if ($bcl.Count -ge 2 -and -not $bleedFixed) { 'high' } else { 'review' }) 'iis2bleed-bugcheck' "$($bcl.Count) system crash(es) with bugcheck 0x3B or 0x12E" "First: $($bcl[0].TimeUtc) ($($bcl[0].BugCheck)). Repeated crashes on an unpatched IIS server can be failed IIS2Bleed attempts; 0x3B also has unrelated causes." $null }
    if ($ae.Count) { Add-Finding 'high' 'eventlog-aspnet' "$($ae.Count) ASP.NET runtime event(s) reference the exploit path" "First: $($ae[0].TimeUtc) (event $($ae[0].Id))" $null }
} else { [void]$Skipped.Add($(if ($SkipEventLogs) { 'Event log hunt (-SkipEventLogs)' } else { 'Event log hunt (needs Windows)' })) }

$allTypes = @(@($CacheHits | ForEach-Object { $_.PayloadTypes }) + @($exploitHits | Where-Object { $_.Outcome -eq 'EXECUTED' -or $_.Outcome -like 'UNCONFIRMED*' } | ForEach-Object { $_.PayloadTypes }) | Where-Object { $_ } | Sort-Object -Unique)
if ($allTypes.Count -gt 1) { $allTypes = @($allTypes | Where-Object { $_ -ne 'unclassified' }) }
$keyTheft = ($allTypes -contains 'machinekey-theft') -or [bool](@($Ev.WorkerChildren | Where-Object { $_.CommandLine -match '(?i)AutoGenKeys|machineKey' }).Count)
$explicitKeyFiles = @($configText.Keys | Where-Object { $configText[$_] -match '(?is)<machineKey\b[^>]*\b(validationKey|decryptionKey)\s*=\s*"(?!AutoGenerate)[0-9A-Fa-f]{16,}' })
$Gain = [ordered]@{
    PayloadTypes         = $allTypes
    PayloadsCompiled     = $CacheHits.Count
    RequestsExecuted     = $executedHits.Count
    BytesReturned        = [long](($executedHits | Measure-Object -Property ScBytes -Sum).Sum)
    CommandsRun          = @($CacheHits | Sort-Object CompiledTime | ForEach-Object { $c = $_; foreach ($x in $c.Commands) { [pscustomobject]@{ CompiledUtc = $c.CompiledUtc; Command = $x; BytesReturned = $c.BytesReturned } } })
    MachineKeyTheft      = $keyTheft
    ExplicitMachineKeyIn = $explicitKeyFiles
    AspNetPagesInWebRoots = $aspNetPageCount
    StolenKeysUsable     = $null
}
if ($keyTheft) {
    $Gain.StolenKeysUsable = if ($SkipHunt) { 'UNKNOWN (web roots not scanned)' } elseif ($aspNetPageCount -gt 0) { "LIKELY: $aspNetPageCount ASP.NET page/handler files exist in site roots, so forged ViewState has a target. Rotate keys now." } else { 'UNLIKELY from site content: no .aspx/.ashx/.asmx files found in site roots. Rotate keys anyway.' }
}

$leakSuspected = $keyTheft -or $BleedCorrelated.Count -gt 0
if ($Ev.ViewStateFailures) { Add-Finding $(if ($leakSuspected) { 'high' } else { 'review' }) 'eventlog-viewstate' "$($Ev.ViewStateFailures) ViewState verification failure(s) (ASP.NET event 1316), $($Ev.ViewStateFirstUtc) to $($Ev.ViewStateLastUtc)" $(if ($leakSuspected) { 'Machine keys may have leaked: these can be forged-ViewState attempts with a wrong key. A forgery made with the right key leaves no 1316.' } else { 'Usually benign (expired pages, web farm key mismatch); a burst from one client is worth a look.' }) $null }
$highFindings = @($Findings | Where-Object { $_.Severity -eq 'high' })
$reviewFindings = @($Findings | Where-Object { $_.Severity -eq 'review' })
$iisPresent = ($Iis.ConfigFound -or $cacheRoots.Count -gt 0 -or $logFiles.Count -gt 0)
$coverageGap = New-Object System.Collections.Generic.List[string]
if (-not $IsAdmin) { [void]$coverageGap.Add('not running elevated') }
if ($cacheErrs.Count) { [void]$coverageGap.Add("$($cacheErrs.Count) access error(s) reading the compile cache") }
if ($cacheUnreadable) { [void]$coverageGap.Add("$cacheUnreadable .compiled file(s) could not be read") }
if ($logReadErrors) { [void]$coverageGap.Add("$logReadErrors IIS log file(s) could not be read") }
if ($ahUnreadable) { [void]$coverageGap.Add('applicationHost.config could not be read, so site and log locations are unknown') }
$siteTotal = [Math]::Max(@($Iis.Sites).Count, $siteTagCount)
if ($iisPresent -and $siteTotal -gt 0 -and $iisLogFileCount -eq 0) { [void]$coverageGap.Add("no IIS log files written since $($SinceUtc.ToString('yyyy-MM-dd')) were found in the configured folders or by searching the fixed drives (logging may be off, or the logs are stored elsewhere)") }

if ($CacheHits.Count) { $Verdict = 'EXPLOITED'; $ExitCode = 2; $Why = "$($CacheHits.Count) compiled exploit payload(s) are on disk." }
elseif ($unconfirmedHits.Count -or $readbackOk.Count) { $Verdict = 'POSSIBLY EXPLOITED'; $ExitCode = 2; $Why = "$($unconfirmedHits.Count) exploit request(s) reached the application without a 404/400 and $($readbackOk.Count) output read-back(s) succeeded, but no compiled payload is on disk (cache cleared, server rebuilt, or the request did not compile)." }
elseif ($BleedCorrelated.Count) { $Verdict = 'SUSPICIOUS'; $ExitCode = 2; $Why = "$($BleedCorrelated.Count) IIS2Bleed over-read response(s) in the IIS logs (CVE-2026-145705); web.config contents, including machineKey and connection strings, may have leaked." }
elseif ($highFindings.Count) { $Verdict = 'SUSPICIOUS'; $ExitCode = 2; $Why = "$($highFindings.Count) high-confidence post-exploitation finding(s) without a NemesIIS request or cache artifact." }
elseif ($coverageGap.Count) { $Verdict = 'INCOMPLETE'; $ExitCode = 3; $Why = 'Coverage gap: ' + ($coverageGap -join '; ') + '.' }
elseif ($exploitHits.Count) { $Verdict = 'ATTEMPTED'; $ExitCode = 1; $Why = "$($exploitHits.Count) exploit request(s) in the IIS logs; none executed." }
elseif (-not $iisPresent) { $Verdict = 'NOT APPLICABLE'; $ExitCode = 0; $Why = 'No IIS configuration, IIS logs or ASP.NET compile cache found on this system.' }
else { $Verdict = 'NO EVIDENCE OF EXPLOITATION'; $ExitCode = 0; $Why = 'No compiled exploit payloads, no exploit requests in the IIS logs, and no high-confidence post-exploitation findings.' }

$Recs = New-Object System.Collections.Generic.List[string]
if ($ExitCode -eq 2) {
    [void]$Recs.Add('Treat this server as compromised. Isolate it or take it out of rotation before anything else.')
    [void]$Recs.Add('Do not patch, reboot or clean up until the evidence zip from this run is off the server and its hash is recorded.')
}
if ($Patch.Status -like 'VULNERABLE*' -or $Patch.Status -like 'PATCHED ON DISK*') { [void]$Recs.Add('Install the December 8, 2026 .NET Framework security update and RESTART the server. The fix is not active until the restart.') }
elseif ($Patch.Status -eq 'UNKNOWN') { [void]$Recs.Add('Patch status could not be confirmed from file versions. Verify against Microsoft''s advisory for CVE-2026-142748.') }
if ($Patch.RestartPending) { [void]$Recs.Add('A restart is pending. Restart before treating this server as patched.') }
if ($CacheHits.Count) { [void]$Recs.Add('After evidence is preserved and the patch is active, clear the listed compile-cache folder(s): cached payloads re-run if their URL is requested again.') }
if ($Bleed.Status -eq 'VULNERABLE' -and -not $Bleed.ProtocolsDisabled) { [void]$Recs.Add("IIS2Bleed (CVE-2026-145705): install $($Bleed.FixKb) and restart. Until then, set EnableHttp2Tls=0, EnableHttp2Cleartext=0 and EnableHttp3=0 (REG_DWORD) under HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters and reboot; record the old values first. This is machine-wide and breaks gRPC and other HTTP/2-only services.") }
elseif ($Bleed.Status -like 'NOT LISTED*' -and -not $Bleed.ProtocolsDisabled) { [void]$Recs.Add('IIS2Bleed (CVE-2026-145705): no fix is listed for this Windows version, which serves HTTP/2. Consider disabling HTTP/2 and HTTP/3 in http.sys, or plan an upgrade.') }
if ($bleedOpen.Count -and -not $bleedFixed) { [void]$Recs.Add("Close the web.config short-name route on $($bleedOpen.Count) site root(s): deny '~' in requestFiltering denyUrlSequences, or strip 8.3 names with fsutil 8dot3name strip (run with /t first). This does not stop the over-read itself.") }
if ($BleedCorrelated.Count -or ($bleedOpenKey.Count -and -not $bleedFixed -and -not $Bleed.ProtocolsDisabled)) { [void]$Recs.Add('Treat every explicit machineKey and connection-string secret in exposed web.config files as leaked. Rotate them after the leak is closed (patch or HTTP/2 off), not before.') }
if ($keyTheft) { [void]$Recs.Add('Machine keys were targeted. Set new explicit validationKey/decryptionKey values, or delete HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\<app pool SID> and recycle the pool, on every node sharing the key. Patching does not close this.') }
if ($allTypes -contains 'command-execution' -or $allTypes -contains 'credential-search') { [void]$Recs.Add('Commands ran as the app pool identity. Rotate every secret that identity could read (connection strings, service and scheduled-task accounts, API and cloud keys) and replace the identity if it is a domain account.') }
if ($allTypes -contains 'cloud-metadata') { [void]$Recs.Add('Cloud metadata was queried. Review and rotate the instance role or managed-identity credentials and check cloud audit logs.') }
if ($allForwarded) { [void]$Recs.Add('Pull the load balancer / WAF logs for the listed request times to get the real source addresses, and add a forwarded-for field to IIS logging.') }
if ($ExitCode -eq 1) { [void]$Recs.Add('Block the exploit patterns at the WAF or load balancer and confirm the patch is active; attempts will continue.') }
if ($Patch.LegacyPathHandlingSites.Count -and $Patch.Status -ne 'PATCHED') { [void]$Recs.Add('Until patched: sites without httpRuntime targetFramework 4.6.2+ run legacy path handling, a precondition of the public exploit chain.') }
if ($reviewFindings.Count) { [void]$Recs.Add("Review the $($reviewFindings.Count) lower-confidence item(s) listed under the hunt; they do not change the verdict on their own.") }
if ($ExitCode -eq 3) { [void]$Recs.Add('Rerun from an elevated prompt (or as SYSTEM) so the compile cache, logs and task files can all be read.') }

$Coverage = [ordered]@{
    Elevated = $IsAdmin; Mode = $(if ($Offline) { "offline image at $Root" } else { 'live' }); WindowStartUtc = (Fmt-Utc $SinceUtc)
    IisConfigFound = $Iis.ConfigFound; Sites = $siteTotal; AppPools = $Iis.Pools.Count; ManagedAppPools = $Iis.ManagedPools
    CacheRoots = $cacheRoots.ToArray(); CompiledFilesScanned = $compiledCount
    LogFolders = $Iis.LogDirs; LogFilesScanned = $iisLogFileCount; HttpErrFilesScanned = $httpErrFiles.Count; ComputerNameInLogs = $computerInLogs; LogLinesScanned = $linesScanned; EarliestLogLineUtc = $earliestLogLine
    WebRootsScanned = $(if ($SkipHunt) { @() } else { $Iis.WebRoots }); EventLogs = $Ev.Coverage; Skipped = $Skipped.ToArray()
}
if ($earliestLogLine -and $earliestLogLine -gt $SinceUtc.AddDays(1).ToString('yyyy-MM-dd HH:mm:ss')) { [void]$Notes.Add("The earliest IIS log line scanned is $earliestLogLine UTC, later than the window start. Earlier logs may have rolled off or be stored elsewhere.") }
foreach ($c in @($Ev.Coverage)) { if ($c.Log -eq 'Security' -and $c.Present -and -not $c.CoversWindow) { [void]$Notes.Add("The Security event log only reaches back to $($c.OldestUtc); process and account events before that are gone.") } }
if (-not $SkipEventLogs -and $IsWin -and @($Ev.WorkerChildren).Count -eq 0 -and $Ev.CompilerRuns -eq 0) { [void]$Notes.Add('No process-creation events with w3wp.exe as parent were found. That is only meaningful if process auditing (Security 4688 with command line) or Sysmon is enabled on this server.') }

$L = New-Object System.Collections.Generic.List[string]
function W([string]$s) { [void]$L.Add($s) }
W "NemesIIS (CVE-2026-142748) triage report"
W "Tool: $ToolName $ToolVersion | IOC set: $IocVersion | Run (UTC): $(Fmt-Utc $RunUtc) | Run as: $([Environment]::UserName)"
W "System: $HostLabel | Mode: $($Coverage.Mode) | Elevated: $IsAdmin | Window start (UTC): $(Fmt-Utc $SinceUtc)"
W ''
W "RESULT: $Verdict  (exit code $ExitCode)"
W "WHY:    $Why"
W "PATCH:  $($Patch.Status)"
W ''
W '== Recommended actions =='
if ($Recs.Count) { $i = 0; foreach ($r in $Recs) { $i++; W "$i. $r" } } else { W 'None beyond keeping the server patched.' }
W ''
W '== Coverage (what this result rests on) =='
W "IIS config found: $($Iis.ConfigFound) | sites: $siteTotal | app pools: $($Iis.Pools.Count) (with managed runtime: $($Iis.ManagedPools))"
W "Compile-cache roots: $($cacheRoots.Count) | .compiled files scanned: $compiledCount | payload hits: $($CacheHits.Count)"
W "IIS log files since window start: $iisLogFileCount (+ $($httpErrFiles.Count) HTTP.sys error log(s)) | lines scanned: $linesScanned | earliest line (UTC): $earliestLogLine$(if ($computerInLogs) { " | computer name in logs: $computerInLogs" })"
foreach ($c in @($Ev.Coverage)) { W ("Event log {0}: present={1} oldest={2} covers window={3}" -f $c.Log, $c.Present, $c.OldestUtc, $c.CoversWindow) }
foreach ($s in $Skipped) { W "Skipped: $s" }
foreach ($n in $Notes) { W "Note: $n" }
if ($Verdict -eq 'NO EVIDENCE OF EXPLOITATION') {
    W 'Limits of a clean result: it cannot see a compile cache that was cleared or a server rebuilt after the fact, logs that rolled off or live on another drive, requests blocked upstream, or payloads that ran only in memory with logging disabled.'
}
W ''
W '== Compiled exploit payloads (compile cache) =='
if ($CacheHits.Count -eq 0) { W 'None.' }
foreach ($c in @($CacheHits | Sort-Object CompiledTime)) {
    W "[$($c.CompiledUtc)] $($c.CompiledFile)"
    W "  Folder:   $($c.Folder)"
    W "  DLL:      $($c.Dll)  SHA-256 $($c.DllSha256)"
    W "  Type:     $($c.PayloadTypes -join ', ')  | token: $($c.Token) | matching requests: $($c.Requests) | bytes returned: $($c.BytesReturned)"
    foreach ($x in $c.Commands) { W "  Command:  $x" }
    foreach ($x in $c.DecodedPowerShell) { W "  Decoded PowerShell: $(Cut $x 500)" }
    W "  Payload source (from .compiled virtualPath):"
    foreach ($pl in ($c.VirtualPath -split '[\u2028\u2029\r\n]+')) { if ($pl.Trim()) { W "    | $(Cut $pl 400)" } }
    W ''
}
W '== IIS log findings =='
W "Exploit requests: $($exploitHits.Count) (executed: $($executedHits.Count), unconfirmed: $($unconfirmedHits.Count), failed/blocked: $($exploitHits.Count - $executedHits.Count - $unconfirmedHits.Count)) | output read-backs returned: $($readbackOk.Count) | known source/tool contacts: $($iocHits.Count) | weak single-indicator lines: $weakCount"
if ($exploitHits.Count) {
    W 'By source:'
    foreach ($g in ($exploitHits | Group-Object Source | Sort-Object Count -Descending | Select-Object -First 30)) { W ("  {0}  x{1}  ({2})" -f $g.Name, $g.Count, ((($g.Group | Select-Object -ExpandProperty UserAgent -Unique | Select-Object -First 3) -join ' | '))) }
    W 'Requests (UTC):'
    if ($exploitHits.Count -gt 2000) { W "  (first 2,000 of $($exploitHits.Count) shown; the JSON file has all of them)" }
    foreach ($h in ($exploitHits | Sort-Object TimeUtc | Select-Object -First 2000)) {
        W ("  {0}  {1,-15}  {2}  {3,7} B  {4,6} ms  {5}  token={6}  [{7}]" -f $h.TimeUtc, $h.Source, $h.Status, $h.ScBytes, $h.TimeTakenMs, $h.Outcome, $h.Token, ($h.PayloadTypes -join ','))
        foreach ($x in $h.Commands) { W "      command: $(Cut $x 300)" }
        if (-not $h.Artifact) { W "      url: $(Cut ($h.Url -replace '[\u2028\u2029\r\n]+', ' | ') 700)" }
        W "      $($h.LogFile):$($h.Line)"
    }
}
foreach ($h in ($LogHits | Where-Object { $_.Kind -eq 'readback' -or $_.Kind -eq 'ioc' } | Sort-Object TimeUtc | Select-Object -First 200)) {
    W ("  {0}  {1,-15}  {2}  {3}  {4}  [{5}]  {6}" -f $h.TimeUtc, $h.Source, $h.Status, $h.Kind, (Cut $h.Url 160), ($h.Indicators -join ','), (Cut $h.UserAgent 80))
}
W ''
W '== What the attacker got =='
if ($Gain.PayloadTypes.Count -eq 0) { W 'Nothing: no payload executed.' }
else {
    W "Payload types: $($Gain.PayloadTypes -join ', ')"
    W "Payloads compiled: $($Gain.PayloadsCompiled) | requests executed: $($Gain.RequestsExecuted) | response bytes returned to the attacker: $($Gain.BytesReturned)"
    foreach ($x in $Gain.CommandsRun) { W ("  [{0}] {1}  ({2} bytes returned)" -f $x.CompiledUtc, (Cut $x.Command 400), $x.BytesReturned) }
    W "Machine key theft: $($Gain.MachineKeyTheft)"
    if ($Gain.MachineKeyTheft) { W "  Stolen keys usable: $($Gain.StolenKeysUsable)"; W "  Explicit machineKey configured in: $(if ($explicitKeyFiles.Count) { $explicitKeyFiles -join '; ' } else { 'none found (autogenerated keys)' })" }
    W 'Response bytes include HTTP headers. To see exactly what was returned, rerun the listed commands under the same identity on a preserved copy.'
}
W ''
W '== Patch and configuration audit =='
W "Status: $($Patch.Status) | OS build: $osBuild | last boot (UTC): $($Patch.LastBootUtc) | latest hotfix: $($Patch.LatestHotfix)"
foreach ($f in $Patch.Files) { W ("  {0}  version {1}  fixed build {2}  -> {3}{4}" -f $f.File, $f.Version, $f.FixedBuild, $f.Status, $(if ($f.CountsTowardVerdict) { '' } else { ' (no app pool uses this runtime)' })) }
foreach ($w in $Patch.LoadedInWorkers) { W "  w3wp PID $($w.Pid) started $($w.StartedUtc): loaded System.Web $($w.LoadedSystemWeb) -> $($w.Status)" }
if ($Patch.HotfixesFound.Count) { W "  Component KBs present: $($Patch.HotfixesFound -join ', ')" }
if ($Patch.PendingRebootFlags.Count) { W "  Pending reboot flags: $($Patch.PendingRebootFlags -join '; ')" }
W "  Stock webadmin folders in WinSxS (the public exploit's compile target): $($Patch.ExploitTargetFolders.Count)"
foreach ($s in $Patch.OverrideSwitches) { W "  Override switch $($s.Switch) (enabled=$($s.Enabled)) in $($s.Where): $($s.Line)" }
foreach ($s in $Patch.LegacyPathHandlingSites) { W "  Legacy path handling (informational): $($s.Config) httpRuntime targetFramework $($s.HttpRuntimeTargetFramework)" }
foreach ($n in $Patch.Notes) { W "  Note: $n" }
W '  Fixed-build numbers come from vendor reporting of Microsoft''s advisory; confirm against MSRC.'
W ''
W '== IIS2Bleed (CVE-2026-145705, http.sys over-read) =='
W "Status: $($Bleed.Status) | exposure: $($Bleed.Exposure)"
W "Windows build: $($Bleed.OsBuild).$($Bleed.Ubr) $($Bleed.Edition) | http.sys: $($Bleed.HttpSysVersion) | fixed build: $($Bleed.FixedBuild) | fix: $($Bleed.FixKb)"
W ("http.sys settings: EnableHttp2Tls={0} EnableHttp2Cleartext={1} EnableHttp3={2} (blank = Windows default) | HTTPS bindings: {3} | NtfsDisable8dot3NameCreation={4} | '~' denied globally: {5}" -f $Bleed.Http2Tls, $Bleed.Http2Cleartext, $Bleed.Http3, $Bleed.HttpsBindings, $Bleed.ShortNameCreation, $Bleed.TildeDeniedGlobally)
foreach ($s in $Bleed.Sites) { W ("  {0}  web.config short name: {1} | explicit machineKey: {2} | runAllManagedModules: {3} | '~' denied: {4} | route: {5}" -f $s.WebRoot, $s.WebConfigShortName, $s.ExplicitMachineKey, $s.RunAllManagedModules, $s.TildeDenied, $s.LeakRoute) }
W "Log evidence: short-name requests $($Bleed.ShortNameRequests) (existing names hit: $($Bleed.ShortNameHitsExisting)) | over-read responses: $(@($Bleed.OverReadResponses).Count) | bugchecks 0x3B/0x12E: $(@($Bleed.BugChecks).Count)"
foreach ($x in (@($Bleed.OverReadResponses) | Select-Object -First 200)) { W ("  {0}  {1,-15}  {2}  {3}" -f $x.TimeUtc, $x.Source, (Cut $x.Url 120), $x.Why); W "      $($x.LogFile):$($x.Line)" }
foreach ($n in $Bleed.Notes) { W "  Note: $n" }
W ''
W '== Post-exploitation hunt =='
W "High-confidence findings: $($highFindings.Count) | items to review: $($reviewFindings.Count) | ASP.NET page files in web roots: $aspNetPageCount"
foreach ($f in ($Findings | Sort-Object @{ Expression = { $_.Severity -ne 'high' } }, Category, Item)) { W ("  [{0}] {1}: {2}" -f $f.Severity.ToUpper(), $f.Category, $f.Item); W "         $($f.Detail)" }
W ''
W '== Event log hunt =='
W "w3wp.exe child processes of interest: $($Ev.WorkerChildren.Count) | compiler runs under w3wp.exe: $($Ev.CompilerRuns) (first $($Ev.CompilerFirstUtc), last $($Ev.CompilerLastUtc)) | webadmin page reads: $($Ev.WebadminReads)"
foreach ($c in ($Ev.WorkerChildren | Select-Object -First 300)) { W ("  {0}  [{1}] {2}  {3}  ({4}, {5})" -f $c.TimeUtc, $c.Severity.ToUpper(), $c.Image, $c.CommandLine, $c.User, $c.Source) }
foreach ($a in $Ev.AccountsCreated) { W "  Account created $($a.TimeUtc): $($a.Account) by $($a.By)" }
foreach ($t in $Ev.TasksCreated) { W "  Task created $($t.TimeUtc): $($t.Task) by $($t.By)" }
foreach ($p in $Ev.PowerShellMatches) { W "  PowerShell $($p.TimeUtc): matched '$($p.Matched)': $($p.Excerpt)" }
foreach ($a in $Ev.AspNetEvents) { W "  ASP.NET event $($a.Id) at $($a.TimeUtc) references the exploit path" }
W ''
W '== Errors =='
if ($Errors.Count) { foreach ($e in $Errors) { W "  $e" } } else { W '  None.' }

$Evidence = [ordered]@{ Built = $false; Zip = $null; Sha256 = $null; Files = 0; Bytes = 0; LogFilesSkipped = @(); Error = $null }
$doCollect = ($Collect -eq 'Always') -or ($Collect -eq 'Auto' -and $ExitCode -eq 2)
if ($doCollect) {
    $zip = $null; $zipCreated = $false
    try {
        Add-Type -AssemblyName System.IO.Compression -ErrorAction SilentlyContinue
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
        $items = New-Object System.Collections.Generic.List[object]
        $folderIdx = @{}
        foreach ($c in $CacheHits) {
            if (-not $folderIdx.ContainsKey($c.Folder)) { $folderIdx[$c.Folder] = $folderIdx.Count + 1 }
            $sub = "compile-cache/{0:D2}_{1}" -f $folderIdx[$c.Folder], ((Split-Path $c.Folder -Leaf) -replace '[^\w.\-]', '_')
            $items.Add([pscustomobject]@{ Source = (PJ $c.Folder $c.CompiledFile); Entry = "$sub/$($c.CompiledFile)"; Why = 'exploit .compiled file' })
            if ($c.DllPath) { $items.Add([pscustomobject]@{ Source = $c.DllPath; Entry = "$sub/$(Split-Path $c.DllPath -Leaf)"; Why = 'compiled payload DLL' }) }
        }
        foreach ($o in $OrphanDlls) { $items.Add([pscustomobject]@{ Source = $o; Entry = "compile-cache/orphans/$(Split-Path $o -Leaf)"; Why = 'payload DLL with no .compiled file' }) }
        $firstHit = ($LogHits | Where-Object { $_.Kind -ne 'weak' -and $_.Time } | Sort-Object Time | Select-Object -First 1).Time
        $cut = if ($firstHit) { $firstHit.AddDays(-1) } else { $SinceUtc }
        $cand = @($logFiles | Where-Object { $logFilesWithHits.Contains($_.FullName) }) + @($logFiles | Where-Object { -not $logFilesWithHits.Contains($_.FullName) -and $_.LastWriteTimeUtc -ge $cut } | Sort-Object LastWriteTimeUtc)
        $budget = [long]$MaxEvidenceMB * 1MB; $skippedLogs = @(); $li = 0
        foreach ($lf in $cand) {
            $isHit = $logFilesWithHits.Contains($lf.FullName)
            if (-not $isHit -and $lf.Length -gt $budget) { $skippedLogs += $lf.FullName; continue }
            $budget -= $lf.Length; $li++
            $items.Add([pscustomobject]@{ Source = $lf.FullName; Entry = ("iis-logs/{0}/{1}" -f ((Split-Path $lf.DirectoryName -Leaf) -replace '[^\w.\-]', '_'), $lf.Name); Why = $(if ($isHit) { 'IIS log with matching requests' } else { 'IIS log inside the exploitation window' }) })
        }
        $Evidence.LogFilesSkipped = $skippedLogs
        $need = [long](($items | ForEach-Object { try { (Get-Item -LiteralPath $_.Source -Force).Length } catch { 0 } } | Measure-Object -Sum).Sum)
        try { $free = (New-Object IO.DriveInfo ([IO.Path]::GetPathRoot((Resolve-Path -LiteralPath $OutputDir).ProviderPath))).AvailableFreeSpace } catch { $free = [long]::MaxValue }
        if ($free -lt ($need / 3) + 1GB) { throw "Not enough free space in $OutputDir for the evidence zip (about $([int]($need / 3MB)) MB needed plus 1 GB kept free for the server, $([int]($free / 1MB)) MB free)." }
        $zip = [IO.Compression.ZipFile]::Open($ZipPath, [IO.Compression.ZipArchiveMode]::Create)
        $zipCreated = $true
        $manifest = New-Object System.Collections.Generic.List[string]
        [void]$manifest.Add('entry,original_path,bytes,created_utc,modified_utc,sha256,reason')
        $seen = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($it in $items) {
            if (-not $seen.Add($it.Entry.ToLowerInvariant())) { continue }
            $src = $null; $es = $null
            try {
                $fi = Get-Item -LiteralPath $it.Source -Force -ErrorAction Stop
                $hx = Get-Sha256 $fi.FullName
                $entry = $zip.CreateEntry($it.Entry, [IO.Compression.CompressionLevel]::Optimal)
                $entry.LastWriteTime = [DateTimeOffset]$fi.LastWriteTime
                $src = New-Object IO.FileStream($fi.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]'ReadWrite, Delete'))
                $es = $entry.Open(); $src.CopyTo($es)
                [void]$manifest.Add(('"{0}","{1}",{2},{3},{4},{5},"{6}"' -f $it.Entry, $fi.FullName, $fi.Length, (Fmt-Utc $fi.CreationTimeUtc), (Fmt-Utc $fi.LastWriteTimeUtc), $hx, $it.Why))
                $Evidence.Files++; $Evidence.Bytes += $fi.Length
            } catch { [void]$Errors.Add("Evidence: could not add $($it.Source): $($_.Exception.Message)") }
            finally { if ($es) { $es.Dispose() }; if ($src) { $src.Dispose() } }
        }
        function Add-TextEntry($Zip, [string]$Name, [string]$Text) { $e = $Zip.CreateEntry($Name, [IO.Compression.CompressionLevel]::Optimal); $s = $e.Open(); try { $b = (New-Object Text.UTF8Encoding($true)).GetBytes($Text); $s.Write($b, 0, $b.Length) } finally { $s.Dispose() } }
        Add-TextEntry $zip 'manifest.csv' ($manifest -join "`r`n")
        $readme = @(
            "NemesIIS evidence package", "System: $HostLabel", "Collected (UTC): $(Fmt-Utc $RunUtc)", "Collected by: $([Environment]::UserName) using $ToolName $ToolVersion",
            "Verdict at collection: $Verdict", "Files: $($Evidence.Files) ($($Evidence.Bytes) bytes before compression)", '',
            'manifest.csv lists every file with its original path, timestamps and SHA-256 taken at collection.',
            'HANDLE AS SENSITIVE: IIS logs can contain session tokens, credentials in URLs and patient or customer data. Compiled DLLs contain attacker code; do not execute them.')
        Add-TextEntry $zip 'README.txt' ($readme -join "`r`n")
        Add-TextEntry $zip 'triage-report.txt' ($L -join "`r`n")
        $zip.Dispose(); $zip = $null
        $Evidence.Built = $true; $Evidence.Zip = $ZipPath; $Evidence.Sha256 = Get-Sha256 $ZipPath
    } catch { $Evidence.Error = $_.Exception.Message; [void]$Errors.Add("Evidence package: $($_.Exception.Message)") }
    finally {
        if ($zip) { try { $zip.Dispose() } catch { } }
        if (-not $Evidence.Built -and $zipCreated -and (TP $ZipPath)) { try { Remove-Item -LiteralPath $ZipPath -Force -ErrorAction Stop } catch { } }
    }
}
W ''
W '== Evidence package =='
if ($Evidence.Built) {
    W "Zip:     $($Evidence.Zip)"
    W "SHA-256: $($Evidence.Sha256)"
    W "Files:   $($Evidence.Files) ($([math]::Round($Evidence.Bytes / 1MB, 1)) MB before compression). Contents: exploit .compiled files, payload DLLs, IIS logs for the window, manifest.csv, this report."
    foreach ($s in $Evidence.LogFilesSkipped) { W "Skipped (over -MaxEvidenceMB): $s" }
    W 'Handle as sensitive: IIS logs can hold session tokens and patient or customer data. Move it over an approved secure channel and record the hash.'
} elseif ($Evidence.Error) { W "NOT BUILT: $($Evidence.Error)" }
else { W "Not built (verdict $Verdict; -Collect $Collect)." }

$Result = [ordered]@{
    Tool = $ToolName; ToolVersion = $ToolVersion; IocVersion = $IocVersion; RunUtc = (Fmt-Utc $RunUtc); System = $HostLabel
    Verdict = $Verdict; ExitCode = $ExitCode; Why = $Why; PatchStatus = $Patch.Status; Recommendations = $Recs.ToArray()
    Coverage = $Coverage; Notes = $Notes.ToArray()
    CacheHits = @($CacheHits | Sort-Object CompiledTime | Select-Object CompiledUtc, Folder, CompiledFile, CompiledSha256, Dll, DllSha256, Token, PayloadTypes, Commands, DecodedPowerShell, Requests, BytesReturned, VirtualPath)
    LogSummary = [ordered]@{ ExploitRequests = $exploitHits.Count; Executed = $executedHits.Count; Unconfirmed = $unconfirmedHits.Count; ReadbacksReturned = $readbackOk.Count; KnownSourceOrToolContacts = $iocHits.Count; WeakLines = $weakCount; Sources = @($exploitHits | Group-Object Source | Sort-Object Count -Descending | ForEach-Object { [ordered]@{ Source = $_.Name; Requests = $_.Count } }) }
    LogHits = @($LogHits | Sort-Object TimeUtc | Select-Object Kind, Outcome, TimeUtc, Source, SourceIsForwarded, ClientIpField, Method, Status, ScBytes, TimeTakenMs, UserAgent, Indicators, Token, PayloadTypes, Commands, Artifact, Url, LogFile, Line)
    AttackerGain = $Gain; Patch = $Patch; IIS2Bleed = $Bleed; Iis = [ordered]@{ Sites = $Iis.Sites; Pools = $Iis.Pools }
    HuntFindings = $Findings.ToArray(); EventLogs = $Ev; Evidence = $Evidence; Errors = $Errors.ToArray()
}
try { [IO.File]::WriteAllLines($ReportPath, $L.ToArray(), (New-Object Text.UTF8Encoding($true))) } catch { $ReportPath = "(NOT WRITTEN: $($_.Exception.Message))" }
try { [IO.File]::WriteAllText($JsonPath, ($Result | ConvertTo-Json -Depth 8), (New-Object Text.UTF8Encoding($false))) } catch { $JsonPath = "(NOT WRITTEN: $($_.Exception.Message))" }

if ($Quiet) {
    Write-Output ("NEMESIIS|{0}|{1}|exit={2}|patch={3}|cache={4}|exploit_requests={5}|executed={6}|high_findings={7}|iis2bleed={8}|bleed_responses={9}|report={10}|evidence={11}" -f $HostLabel, $Verdict, $ExitCode, $Patch.Status, $CacheHits.Count, $exploitHits.Count, $executedHits.Count, $highFindings.Count, $Bleed.Status, @($Bleed.OverReadResponses).Count, $ReportPath, $Evidence.Zip)
} else {
    Write-Output ''
    Write-Output "NemesIIS triage | $HostLabel | $(Fmt-Utc $RunUtc) | elevated: $IsAdmin"
    Write-Output "RESULT: $Verdict  (exit code $ExitCode)"
    Write-Output "WHY:    $Why"
    Write-Output "PATCH:  $($Patch.Status)"
    Write-Output "IIS2BLEED: $($Bleed.Status) | $($Bleed.Exposure)"
    Write-Output ("Compiled payloads: {0} | exploit requests: {1} (executed {2}, unconfirmed {3}) | hunt: {4} high, {5} to review | errors: {6}" -f $CacheHits.Count, $exploitHits.Count, $executedHits.Count, $unconfirmedHits.Count, $highFindings.Count, $reviewFindings.Count, $Errors.Count)
    if ($Gain.PayloadTypes.Count) { Write-Output "Attacker activity: $($Gain.PayloadTypes -join ', ')" }
    if ($Recs.Count) { Write-Output 'Next:'; $i = 0; foreach ($r in $Recs) { $i++; Write-Output "  $i. $r" } }
    Write-Output "Report:   $ReportPath"
    Write-Output "JSON:     $JsonPath"
    if ($Evidence.Built) { Write-Output "Evidence: $($Evidence.Zip)"; Write-Output "          SHA-256 $($Evidence.Sha256)" }
    elseif ($Evidence.Error) { Write-Output "Evidence: NOT BUILT - $($Evidence.Error)" }
}
exit $ExitCode
