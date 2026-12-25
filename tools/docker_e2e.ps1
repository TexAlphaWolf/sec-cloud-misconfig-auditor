# End to end inside the image, from PowerShell: the demo project and the trap set scanned in every format, exit
# codes, the rule list, and the image's own Dockerfile (read-only root, no capabilities, no network).
# Needs Docker Desktop. Usage: .\tools\docker_e2e.ps1 [-Image iacaudit]
param([string]$Image = "iacaudit")
$ErrorActionPreference = "Stop"

$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$vol = "iacaudit-e2e-$(Get-Random)"
$secure = @("--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--network", "none")
$bench = Join-Path $root "bench"
$dockerfile = Join-Path $root "Dockerfile"
$mounts = @("-v", "${vol}:/work", "-v", "${bench}:/bench:ro")

# Windows PowerShell 5.1 turns a program's message on stderr into an error under "Stop": every command runs with
# errors not terminating, and only its exit code and standard output are looked at.
function Invoke-Docker([string[]]$DockerArgs) {
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $out = docker @DockerArgs 2>&1 | Out-String
    $code = $LASTEXITCODE
    $ErrorActionPreference = $old
    [pscustomobject]@{ Code = $code; Out = $out }
}
function Invoke-Tool([int[]]$Allowed, [string[]]$ToolArgs) {
    $r = Invoke-Docker (@("run", "--rm") + $secure + $mounts + @($Image) + $ToolArgs)
    if ($Allowed -notcontains $r.Code) { throw "iacaudit $ToolArgs exited with $($r.Code): $($r.Out)" }
    $r.Out
}
function Invoke-Python([string]$Code) {
    # single quotes only inside $Code: Windows PowerShell 5.1 mangles double quotes in an argument to a program
    $r = Invoke-Docker (@("run", "--rm") + $secure + $mounts + @("--entrypoint", "python", $Image, "-c", $Code))
    if ($r.Code -ne 0) { throw "check failed: $($r.Out)" }
    Write-Host $r.Out.Trim()
}
function Assert-Contains($text, $needle) { if ($text -notmatch [regex]::Escape($needle)) { throw "expected '$needle' in: $text" } }

try {
    $uid = (Invoke-Docker @("run", "--rm", "--entrypoint", "id", $Image, "-u")).Out.Trim()
    if ($uid -eq "0") { throw "the image runs as root" }
    docker volume create $vol | Out-Null
    $r = Invoke-Docker @("run", "--rm", "--user", "0", "-v", "${vol}:/work", "--entrypoint", "chown", $Image, "10001", "/work")
    if ($r.Code -ne 0) { throw "could not prepare the volume: $($r.Out)" }

    Invoke-Tool @(0) @("demo", "/work/demo") | Out-Null
    Assert-Contains (Invoke-Tool @(1) @("scan", "/work/demo")) "26 findings (4 critical, 8 high, 5 medium, 9 low), 1 suppressed"
    Invoke-Tool @(0) @("scan", "/work/demo", "--fail-on", "none") | Out-Null
    Invoke-Tool @(0) @("scan", "/work/demo", "--only", "AWS031") | Out-Null
    Invoke-Tool @(2) @("scan", "/work/missing") | Out-Null
    foreach ($fmt in @("json", "sarif", "markdown")) {
        Invoke-Tool @(1) @("scan", "/work/demo", "-f", $fmt, "-o", "/work/report.$fmt") | Out-Null
    }
    Invoke-Python "import json; s = json.load(open('/work/report.sarif')); r = s['runs'][0]; assert s['version'] == '2.1.0'; assert len(r['tool']['driver']['rules']) == 59; assert len(r['results']) == 27; assert sum(1 for x in r['results'] if 'suppressions' in x) == 1; j = json.load(open('/work/report.json')); assert j['summary']['findings'] == 26; print('reports ok')"

    $r = Invoke-Docker (@("run", "--rm") + $secure + $mounts + @("--entrypoint", "python", $Image, "/bench/prepare_trap.py", "/bench/trap", "/work/trap"))
    if ($r.Code -ne 0) { throw "prepare_trap failed: $($r.Out)" }
    Invoke-Tool @(1) @("scan", "/work/trap", "-f", "json", "-o", "/work/trap.json") | Out-Null
    Invoke-Python "import json; e = json.load(open('/work/trap/expected.json'))['cases']; j = json.load(open('/work/trap.json')); assert j['errors'] == []; assert j['summary']['findings'] == sum(len(c['expected']) for c in e.values()), j['summary']; print('trap ok:', len(e), 'cases')"

    $rules = @((Invoke-Tool @(0) @("rules")).Trim() -split "`r?`n")
    if ($rules.Count -ne 59) { throw "expected 59 rules, got $($rules.Count)" }
    $r = Invoke-Docker (@("run", "--rm") + $secure + @("-v", "${dockerfile}:/src/Dockerfile:ro", $Image, "scan", "/src"))
    if ($r.Code -ne 0) { throw "the image's own Dockerfile has findings: $($r.Out)" }
    Write-Host "docker e2e ok"
}
finally {
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    docker volume rm -f $vol 2>&1 | Out-Null
    $ErrorActionPreference = $old
}
