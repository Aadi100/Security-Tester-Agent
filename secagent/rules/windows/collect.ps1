# secagent: run one Windows app and record what it does. Written for Windows PowerShell 5.1 (Windows Sandbox has it).
# It only reads system state; the one thing it starts is the app itself (and msiexec for an .msi, in Windows Sandbox only).
# Output: <Out>\results.json, copies of small text files the app wrote under <Out>\files, and <Out>\done.txt at the end.
param(
    [Parameter(Mandatory = $true)][string]$App,
    [Parameter(Mandatory = $true)][string]$Out,
    [int]$Wait = 30,
    [string]$Arguments = "",
    [switch]$Install
)
$ErrorActionPreference = "SilentlyContinue"
New-Item -ItemType Directory -Force -Path $Out | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $Out "files") | Out-Null
$notes = New-Object System.Collections.ArrayList

function Get-RunKeys {
    $out = @()
    foreach ($k in @("HKCU:\Software\Microsoft\Windows\CurrentVersion\Run", "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
                     "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run", "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
                     "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run")) {
        $item = Get-ItemProperty -Path $k
        if ($item) {
            foreach ($p in $item.PSObject.Properties) {
                if ($p.Name -notlike "PS*") { $out += [pscustomobject]@{ key = $k; name = $p.Name; value = [string]$p.Value } }
            }
        }
    }
    return $out
}
function Get-Services { Get-CimInstance Win32_Service | Select-Object Name, PathName, StartName, StartMode }
function Get-Tasks { Get-ScheduledTask | ForEach-Object { $_.TaskPath + $_.TaskName } }
function Get-Listeners { Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess }
$watchDirs = @($env:APPDATA, $env:LOCALAPPDATA, $env:ProgramData, $env:TEMP, (Join-Path $env:USERPROFILE "Documents"))
function Get-FileState {
    $h = @{}
    foreach ($d in $watchDirs) {
        if ($d -and (Test-Path $d)) {
            Get-ChildItem -Path $d -Recurse -File -Force | Select-Object -First 20000 | ForEach-Object { $h[$_.FullName] = $_.LastWriteTimeUtc.Ticks }
        }
    }
    return $h
}

$before = @{ run = @(Get-RunKeys); services = @(Get-Services); tasks = @(Get-Tasks); listen = @(Get-Listeners) }
$filesBefore = Get-FileState
$start = Get-Date

# ---- start the app
$proc = $null
if ($Install) {
    if ($App -like "*.msi") {
        $p = Start-Process -FilePath "msiexec.exe" -ArgumentList @("/i", "`"$App`"", "/qn", "/norestart") -PassThru -Wait
        [void]$notes.Add("msiexec exit code $($p.ExitCode)")
    } else {
        $p = Start-Process -FilePath $App -ArgumentList $Arguments -PassThru
        [void]$notes.Add("installer started")
    }
    $proc = $p
} else {
    if ($Arguments) { $proc = Start-Process -FilePath $App -ArgumentList $Arguments -PassThru }
    else { $proc = Start-Process -FilePath $App -PassThru }
}
if (-not $proc) {
    [void]$notes.Add("the app could not be started")
}

# ---- watch it
$pids = @{}
if ($proc) { $pids[$proc.Id] = $true }
$conns = @{}
$listens = @{}
$modules = @{}
$children = @{}
$deadline = (Get-Date).AddSeconds($Wait)
$exitCode = $null
while ((Get-Date) -lt $deadline) {
    $all = Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, CommandLine, ExecutablePath
    $grew = $true
    while ($grew) {
        $grew = $false
        foreach ($x in $all) {
            if ($pids.ContainsKey([int]$x.ParentProcessId) -and -not $pids.ContainsKey([int]$x.ProcessId)) {
                $pids[[int]$x.ProcessId] = $true; $grew = $true
                $children[[int]$x.ProcessId] = [pscustomobject]@{ name = $x.Name; path = $x.ExecutablePath; cmd = [string]$x.CommandLine }
            }
        }
    }
    foreach ($id in @($pids.Keys)) {
        foreach ($c in @(Get-NetTCPConnection -OwningProcess $id)) {
            if ($c.State -eq "Listen") { $listens["$($c.LocalAddress):$($c.LocalPort)"] = $true }
            elseif ($c.RemoteAddress -and $c.RemoteAddress -notin @("0.0.0.0", "::", "127.0.0.1", "::1")) {
                $conns["$($c.RemoteAddress):$($c.RemotePort)"] = $true
            }
        }
        foreach ($u in @(Get-NetUDPEndpoint -OwningProcess $id)) { $listens["udp/$($u.LocalAddress):$($u.LocalPort)"] = $true }
        $gp = Get-Process -Id $id
        if ($gp) { foreach ($m in @($gp.Modules)) { if ($m.FileName) { $modules[$m.FileName] = $true } } }
    }
    if ($proc -and $proc.HasExited -and $exitCode -eq $null) {
        $exitCode = $proc.ExitCode
        $alive = @($pids.Keys | Where-Object { Get-Process -Id $_ })
        if ($alive.Count -eq 0) { break }
    }
    Start-Sleep -Seconds 2
}
$ran = [int]((Get-Date) - $start).TotalSeconds

# ---- what changed
$after = @{ run = @(Get-RunKeys); services = @(Get-Services); tasks = @(Get-Tasks) }
$newRun = @($after.run | Where-Object { $r = $_; -not ($before.run | Where-Object { $_.key -eq $r.key -and $_.name -eq $r.name }) })
$newServices = @($after.services | Where-Object { $s = $_; -not ($before.services | Where-Object { $_.Name -eq $s.Name }) })
$newTasks = @($after.tasks | Where-Object { $before.tasks -notcontains $_ })
$filesAfter = Get-FileState
$written = @()
foreach ($f in $filesAfter.Keys) {
    if (-not $filesBefore.ContainsKey($f) -or $filesBefore[$f] -ne $filesAfter[$f]) { $written += $f }
}
$written = @($written | Where-Object { $_ -notlike "$Out*" } | Select-Object -First 500)
$i = 0
$copied = @()
foreach ($f in $written) {
    $fi = Get-Item -LiteralPath $f -Force
    if ($fi -and $fi.Length -lt 262144 -and $fi.Extension -match '^\.(txt|log|json|xml|ini|cfg|conf|config|yaml|yml|db|sqlite|sqlite3|dat|properties|toml|plist|reg|js|html)$') {
        $i += 1
        $dest = Join-Path (Join-Path $Out "files") ("{0:D3}{1}" -f $i, $fi.Extension)
        Copy-Item -LiteralPath $f -Destination $dest -Force
        $copied += [pscustomobject]@{ source = $f; copy = (Split-Path $dest -Leaf) }
    }
}

# ---- who may change the app's files (write access for ordinary users = privilege escalation risk)
function Get-WeakAcl([string]$path) {
    $acl = Get-Acl -LiteralPath $path
    if (-not $acl) { return $null }
    $weak = @($acl.Access | Where-Object {
        $_.AccessControlType -eq "Allow" -and
        ($_.IdentityReference -match "Everyone|BUILTIN\\Users|Authenticated Users|INTERACTIVE") -and
        ($_.FileSystemRights -match "Write|Modify|FullControl|CreateFiles|AppendData")
    } | ForEach-Object { "$($_.IdentityReference): $($_.FileSystemRights)" })
    if ($weak.Count) { return [pscustomobject]@{ path = $path; who = $weak } }
    return $null
}
$acls = @()
$exeDirs = @{}
foreach ($c in $children.Values) { if ($c.path) { $exeDirs[(Split-Path $c.path -Parent)] = $true } }
foreach ($s in $newServices) {
    if ($s.PathName) {
        $bin = ($s.PathName -replace '^"([^"]+)".*$', '$1')
        if ($bin -eq $s.PathName) { $bin = ($s.PathName -split ' ')[0] }
        $exeDirs[(Split-Path $bin -Parent)] = $true
        $a = Get-WeakAcl $bin; if ($a) { $acls += $a }
    }
}
foreach ($d in $exeDirs.Keys) {
    if ($d -and $d -notlike "$env:WINDIR*" -and $d -notlike "$env:USERPROFILE*" -and $d -notlike "$env:TEMP*") {
        $a = Get-WeakAcl $d; if ($a) { $acls += $a }
    }
}

# ---- stop what we started
foreach ($id in @($pids.Keys)) { Stop-Process -Id $id -Force }

$result = [pscustomobject]@{
    app = $App; seconds = $ran; exit_code = $exitCode; notes = @($notes)
    connections = @($conns.Keys); listening = @($listens.Keys); modules = @($modules.Keys)
    children = @($children.Values); run_keys = $newRun; services = $newServices; tasks = $newTasks
    files_written = $written; files_copied = $copied; weak_acls = $acls
    computer = [pscustomobject]@{ sandbox = ($env:USERNAME -eq "WDAGUtilityAccount"); os = [string][Environment]::OSVersion.Version }
}
$result | ConvertTo-Json -Depth 5 | Out-File -FilePath (Join-Path $Out "results.json") -Encoding utf8
"done" | Out-File -FilePath (Join-Path $Out "done.txt") -Encoding ascii
