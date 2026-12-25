# The real measurement: iacaudit, Checkov and Trivy, each in its own container, on the trap set and on the public
# repositories of bench/corpora.json checked out at their pinned commits; then the comparison and the figure.
#
# The repositories are cloned into .\corpora (a few hundred MB, ignored by git); every tool reads them through a
# read-only mount, and the tools' reports and timings go to .\results. Checkov runs without a network
# (--skip-download); Trivy downloads its checks bundle once into the Docker volume trivy-cache.
# Usage: .\tools\run_real.ps1 [-Out results] [-Corpora corpora]
param(
    [string]$Out = "results",
    [string]$Corpora = "corpora",
    [string]$Checkov = "3.4.17",
    [string]$Trivy = "0.77.0"
)
$ErrorActionPreference = "Continue"

function Write-Text($path, $text) {
    [IO.File]::WriteAllText($path, ((($text | Out-String) -replace "`r`n", "`n").TrimEnd() + "`n"), (New-Object System.Text.UTF8Encoding $false))
}
function Write-Json($path, $value) { Write-Text $path ($value | ConvertTo-Json -Depth 6) }

$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
Set-Location $root
$list = (Get-Content -Raw -Encoding UTF8 (Join-Path $root "bench\corpora.json") | ConvertFrom-Json).corpora
if (Test-Path $Out) { Remove-Item -Recurse -Force $Out }
New-Item -ItemType Directory -Force -Path $Out, $Corpora | Out-Null
$outFull = (Resolve-Path -LiteralPath $Out).Path
$corporaFull = (Resolve-Path -LiteralPath $Corpora).Path
$benchFull = Join-Path $root "bench"

Write-Host "== repositories at their pinned commits =="
foreach ($c in $list) {
    $dir = Join-Path $corporaFull $c.name
    $head = ""
    if (Test-Path (Join-Path $dir ".git")) { $head = (git -C $dir rev-parse HEAD 2>$null | Out-String).Trim() }
    if ($head -ne $c.commit) {
        if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
        git init -q $dir
        git -C $dir fetch -q --depth 1 $c.url $c.commit 2>&1 | Out-Host
        git -C $dir -c advice.detachedHead=false checkout -q FETCH_HEAD 2>&1 | Out-Host
        $head = (git -C $dir rev-parse HEAD 2>$null | Out-String).Trim()
    }
    if ($head -ne $c.commit) { Write-Host "could not check out $($c.name) at $($c.commit)"; exit 1 }
    Write-Host "$($c.name) $head"
}

Write-Host "== images =="
docker build -t iacaudit .
if ($LASTEXITCODE -ne 0) { Write-Host "docker build failed"; exit 1 }
docker pull "bridgecrew/checkov:$Checkov" | Out-Host
docker pull "aquasec/trivy:$Trivy" | Out-Host
docker volume create trivy-cache | Out-Null
$secure = @("--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges")

Write-Host "== trap set (credentials filled in) =="
$trapDir = Join-Path $corporaFull "trap"
if (Test-Path $trapDir) { Remove-Item -Recurse -Force $trapDir }
docker run --rm @secure --network none -v "${benchFull}:/bench:ro" -v "${corporaFull}:/corpora" --entrypoint python iacaudit /bench/prepare_trap.py /bench/trap /corpora/trap 2>&1 | Out-Host
if ($LASTEXITCODE -ne 0) { Write-Host "prepare_trap failed"; exit 1 }

# one target: iacaudit, Checkov and Trivy in turn, each timed (container start included) with its exit code kept
function Invoke-Target([string]$Name) {
    $res = Join-Path $outFull $Name
    New-Item -ItemType Directory -Force -Path $res | Out-Null
    $src = Join-Path $corporaFull $Name
    $times = [ordered]@{}

    $t = Measure-Command {
        docker run --rm @secure --network none -v "${src}:/src/${Name}:ro" -v "${res}:/out" iacaudit scan "/src/$Name" -f json -o /out/iacaudit.json 2>&1 | Out-Null
        $script:code = $LASTEXITCODE
    }
    $times["iacaudit"] = [math]::Round($t.TotalSeconds, 2)
    $times["iacaudit_exit"] = $script:code

    $t = Measure-Command {
        docker run --rm --network none -v "${src}:/src/${Name}:ro" -v "${res}:/out" -w /src "bridgecrew/checkov:$Checkov" `
            -d $Name -o json --output-file-path /out/checkov --quiet --compact --skip-download `
            --framework terraform cloudformation kubernetes dockerfile secrets 2>&1 | Out-File -Encoding utf8 (Join-Path $res "checkov.log")
        $script:code = $LASTEXITCODE
    }
    $times["checkov"] = [math]::Round($t.TotalSeconds, 2)
    $times["checkov_exit"] = $script:code
    $report = Join-Path $res "checkov\results_json.json"
    if (Test-Path $report) { Move-Item -Force $report (Join-Path $res "checkov.json"); Remove-Item -Recurse -Force (Join-Path $res "checkov") }

    $t = Measure-Command {
        docker run --rm -v trivy-cache:/root/.cache/trivy -v "${src}:/src/${Name}:ro" -v "${res}:/out" "aquasec/trivy:$Trivy" `
            config --quiet --format json --output /out/trivy.json --exit-code 0 "/src/$Name" 2>&1 | Out-File -Encoding utf8 (Join-Path $res "trivy.log")
        $script:code = $LASTEXITCODE
    }
    $times["trivy"] = [math]::Round($t.TotalSeconds, 2)
    $times["trivy_exit"] = $script:code
    Write-Host ("{0,-30} iacaudit {1,6} s (exit {2})  checkov {3,6} s (exit {4})  trivy {5,6} s (exit {6})" -f $Name, $times["iacaudit"], $times["iacaudit_exit"], $times["checkov"], $times["checkov_exit"], $times["trivy"], $times["trivy_exit"])
    $times
}

Write-Host "== scans (the trap set first: it also warms up Trivy's checks cache) =="
$timings = [ordered]@{}
$timings["trap"] = Invoke-Target "trap"
foreach ($c in $list) { $timings[$c.name] = Invoke-Target $c.name }
Write-Json (Join-Path $outFull "timings.json") $timings

$ckv = (docker run --rm "bridgecrew/checkov:$Checkov" --version 2>$null | Out-String).Trim()
$trvText = (docker run --rm -v trivy-cache:/root/.cache/trivy "aquasec/trivy:$Trivy" --version 2>$null | Out-String) -split "`r?`n"
$trv = (($trvText | Where-Object { $_ -match "^Version:" } | Select-Object -First 1) -replace "^Version:\s*", "").Trim()
$bundle = (($trvText | Where-Object { $_ -match "Digest:" } | Select-Object -First 1) -replace "^.*Digest:\s*", "").Trim()
$versions = [ordered]@{ checkov = $ckv; trivy = $trv; trivy_checks = $bundle; docker = (docker version --format "{{.Server.Version}}" 2>$null | Out-String).Trim() }
Write-Json (Join-Path $outFull "versions.json") $versions
Write-Host "versions: checkov $($versions.checkov), trivy $($versions.trivy) (checks bundle $($versions.trivy_checks))"

Write-Host "== measure =="
docker run --rm @secure --network none -v "${benchFull}:/bench:ro" -v "${corporaFull}:/corpora:ro" -v "${outFull}:/out" iacaudit `
    measure --list /bench/corpora.json --corpora /corpora --results /out --trap /corpora/trap --out /out/report 2>&1 | Out-Host
if ($LASTEXITCODE -ne 0) { Write-Host "measure failed"; exit 1 }

$cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name
$ram = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB)
Write-Text (Join-Path $outFull "machine.txt") "$cpu, $ram GB RAM, $((Get-CimInstance Win32_OperatingSystem).Caption), Docker $($versions.docker)"

$zip = "$Out.zip"
if (Test-Path $zip) { Remove-Item -Force $zip }
Compress-Archive -Path (Join-Path $outFull "*") -DestinationPath $zip
Write-Host "done: $Out (and $zip)"
