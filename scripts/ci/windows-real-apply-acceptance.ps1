#Requires -Version 7.2
# #1764 items 2 & 3: hosted Windows acceptance for real supervised apply
# (exit 100 -> new signed release) and real flush-failure rollback (exit 75 ->
# restored binaries + failed-upgrade hold).
param(
    [Parameter(Mandatory)] [string]$Evidence,
    [Parameter(Mandatory)] [string]$Work,
    [string]$Repo = 'saorsa-labs/x0x',
    [string]$BaseTag = '',
    [string]$TargetTag = '',
    [string]$BaseX0xd = '',
    [string]$BaseX0x = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

New-Item -ItemType Directory -Force -Path $Evidence, $Work | Out-Null
$Evidence = [System.IO.Path]::GetFullPath($Evidence)
$Work = [System.IO.Path]::GetFullPath($Work)
$checks = [System.Collections.Generic.List[object]]::new()
$facts = [ordered]@{}

function Add-Check([string]$Item, [string]$Name, [bool]$Pass, $Detail) {
    $checks.Add([pscustomobject]@{ item = $Item; check = $Name; pass = $Pass; detail = "$Detail" })
    $mark = if ($Pass) { 'PASS' } else { 'FAIL' }
    Write-Host "[$mark] item $Item - $Name - $Detail"
}

function Invoke-Native([scriptblock]$Command) {
    $saved = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { & $Command } finally { $ErrorActionPreference = $saved }
}

function Wait-Until([scriptblock]$Condition, [int]$Seconds, [int]$PollMs = 200) {
    $deadline = [DateTime]::UtcNow.AddSeconds($Seconds)
    while ([DateTime]::UtcNow -lt $deadline) {
        if (& $Condition) { return $true }
        Start-Sleep -Milliseconds $PollMs
    }
    return [bool](& $Condition)
}

function Get-FileSha256([string]$Path) {
    (Get-FileHash -Algorithm SHA256 -Path $Path).Hash.ToLowerInvariant()
}

function Get-HealthBody([string]$Address) {
    try {
        $resp = Invoke-WebRequest -Uri "http://$Address/health" -TimeoutSec 5 -SkipHttpErrorCheck
        if ($resp.StatusCode -ne 200) { return $null }
        return ($resp.Content | ConvertFrom-Json)
    } catch { return $null }
}

function Get-JsonProp($Obj, [string]$Name) {
    if ($null -eq $Obj) { return $null }
    $prop = $Obj.PSObject.Properties[$Name]
    if ($prop) { $prop.Value } else { $null }
}

function Find-ChildX0xdProcess([int]$WrapperPid, [int]$ExcludePid = 0) {
    $cims = @(Get-CimInstance Win32_Process -Filter "Name = 'x0xd.exe'" |
        Where-Object { $_.ParentProcessId -eq $WrapperPid -and $_.ProcessId -ne $ExcludePid })
    if ($cims.Count -eq 0) { return $null }
    try {
        $proc = [System.Diagnostics.Process]::GetProcessById([int]$cims[0].ProcessId)
        $null = $proc.Handle
        return $proc
    } catch { return $null }
}

function Stop-WrapperCleanly($WrapperProc, [string]$DataDir) {
    $portFile = Join-Path $DataDir 'api.port'
    $tokenFile = Join-Path $DataDir 'api-token'
    $status = 0
    if ((Test-Path $portFile) -and (Test-Path $tokenFile)) {
        $addr = (Get-Content -Raw $portFile).Trim()
        $tok = (Get-Content -Raw $tokenFile).Trim()
        $status = $(try {
            (Invoke-WebRequest -Method Post -Uri "http://$addr/shutdown" `
                -Headers @{ Authorization = "Bearer $tok" } -TimeoutSec 10 -SkipHttpErrorCheck).StatusCode
        } catch { 0 })
    }
    $ended = Wait-Until { $WrapperProc.HasExited } 90
    $exitCode = if ($ended) { $WrapperProc.ExitCode } else { -1 }
    if (-not $ended) {
        Stop-Process -Id $WrapperProc.Id -Force -ErrorAction SilentlyContinue
    }
    Get-Process -Name x0xd -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    [pscustomobject]@{ http = $status; ended = $ended; exit_code = $exitCode }
}

function Write-IsolatedUpgradeConfig([string]$Instance, [string]$DataDir, [string]$IdentityDir, [string]$RepoName, [string]$EvidenceCopy) {
    $configDir = Join-Path $env:APPDATA "x0x-$Instance"
    New-Item -ItemType Directory -Force -Path $configDir | Out-Null
    $configPath = Join-Path $configDir 'config.toml'
    @"
network_id = "x0x.acceptance.issue1764.$Instance"
data_dir = '$DataDir'
identity_dir = '$IdentityDir'
bind_address = "127.0.0.1:0"
api_address = "127.0.0.1:0"
bootstrap_peers = []
mdns_enabled = false
port_mapping_enabled = false
rendezvous_enabled = false
log_level = "info"

[update]
enabled = true
stop_on_upgrade = true
gossip_updates = false
fallback_check_interval_minutes = 0
rollout_window_minutes = 0
repo = "$RepoName"

[history]
enabled = false
"@ | Set-Content -Encoding ascii -Path $configPath
    Copy-Item $configPath $EvidenceCopy
}

$activeWrapper = $null
$injectedLink = $null
try {
    # Discover signed Windows release(s) unless pinned by parameter.
    if (-not $TargetTag -or (-not $BaseTag -and (-not $BaseX0xd -or -not $BaseX0x))) {
        $rawReleases = & gh api "repos/$Repo/releases?per_page=15"
        if ($LASTEXITCODE -ne 0) { throw "gh api releases failed ($LASTEXITCODE)" }
        $releases = @($rawReleases | ConvertFrom-Json | Where-Object {
            -not $_.draft -and -not $_.prerelease -and
            (@($_.assets | Where-Object { $_.name -eq 'x0x-windows-x64.zip' }).Count -gt 0) -and
            (@($_.assets | Where-Object { $_.name -eq 'release-manifest.json' }).Count -gt 0) -and
            (@($_.assets | Where-Object { $_.name -eq 'release-manifest.json.sig' }).Count -gt 0)
        })
        $needCount = if ($BaseX0xd -and $BaseX0x) { 1 } else { 2 }
        if ($releases.Count -lt $needCount) { throw "need at least $needCount signed Windows release(s) on $Repo" }
        if (-not $TargetTag) { $TargetTag = [string]$releases[0].tag_name }
        if (-not $BaseTag -and $releases.Count -ge 2) { $BaseTag = [string]$releases[1].tag_name }
        $publishedAt = [DateTimeOffset]::Parse([string]$releases[0].published_at)
        $ageDays = ([DateTimeOffset]::UtcNow - $publishedAt).TotalDays
        $facts.target_release_age_days = [Math]::Round($ageDays, 2)
        if ($ageDays -ge 29.5) {
            throw "latest release $TargetTag is $([Math]::Round($ageDays, 1)) days old (exceeds 30-day manifest freshness window)"
        }
    }
    $baseVersion = $BaseTag.TrimStart('v')
    $targetVersion = $TargetTag.TrimStart('v')
    $facts.repo = $Repo
    $facts.base_tag = $BaseTag
    $facts.target_tag = $TargetTag
    Write-Host "Real supervised apply acceptance: $BaseTag -> $TargetTag ($Repo)"

    if ($BaseX0xd -and $BaseX0x) {
        $srcX0xd = Get-Item (Resolve-Path $BaseX0xd).ProviderPath
        $srcX0x = Get-Item (Resolve-Path $BaseX0x).ProviderPath
        $facts.base_source = 'local-build'
    } else {
        # Download and unpack the signed base Windows archive once.
        $dlDir = Join-Path $Work 'download'
        $unpackDir = Join-Path $Work 'unpack'
        New-Item -ItemType Directory -Force -Path $dlDir, $unpackDir | Out-Null
        Invoke-Native { gh release download $BaseTag -R $Repo -p 'x0x-windows-x64.zip' -D $dlDir --clobber }
        if ($LASTEXITCODE -ne 0) { throw "failed to download $BaseTag x0x-windows-x64.zip" }
        Expand-Archive -Path (Join-Path $dlDir 'x0x-windows-x64.zip') -DestinationPath $unpackDir -Force
        $srcX0xd = Get-ChildItem -Path $unpackDir -Recurse -File -Filter 'x0xd.exe' | Select-Object -First 1
        $srcX0x = Get-ChildItem -Path $unpackDir -Recurse -File -Filter 'x0x.exe' | Select-Object -First 1
        if ($null -eq $srcX0xd -or $null -eq $srcX0x) { throw "archive for $BaseTag missing x0xd.exe or x0x.exe" }
        $facts.base_source = 'github-release'
    }
    $baseX0xdHash = Get-FileSha256 $srcX0xd.FullName
    $baseX0xHash = Get-FileSha256 $srcX0x.FullName
    $facts.base_x0xd_sha256 = $baseX0xdHash
    $facts.base_x0x_sha256 = $baseX0xHash

    # =========================================================================
    # Item 2: Real supervised apply (base -> target, exit 100 -> upgraded)
    # =========================================================================
    $inst2 = 'accept1764apply'
    $bin2 = Join-Path $Work 'item2-bin'
    $root2 = Join-Path $Work 'item2-root'
    $data2 = Join-Path $root2 'data'
    $ident2 = Join-Path $root2 'identity'
    New-Item -ItemType Directory -Force -Path $bin2, $data2, $ident2 | Out-Null
    Copy-Item $srcX0xd.FullName (Join-Path $bin2 'x0xd.exe')
    Copy-Item $srcX0x.FullName (Join-Path $bin2 'x0x.exe')
    $x0xd2 = Join-Path $bin2 'x0xd.exe'
    $x0x2 = Join-Path $bin2 'x0x.exe'

    Write-IsolatedUpgradeConfig $inst2 $data2 $ident2 $Repo (Join-Path $Evidence 'item2-config.toml')
    $auto2Log = Join-Path $Evidence 'item2-autostart.log'
    Invoke-Native { & $x0x2 autostart --name $inst2 *> $auto2Log }
    $auto2Exit = $LASTEXITCODE
    Invoke-Native { schtasks /Delete /TN x0xd /F *> $null }
    $wrapper = Join-Path $env:APPDATA 'x0x\x0xd-wrapper.ps1'
    if ($auto2Exit -ne 0 -or -not (Test-Path $wrapper)) { throw "item 2 autostart failed (exit $auto2Exit)" }
    Copy-Item $wrapper (Join-Path $Evidence 'item2-wrapper.ps1')

    $stdout2 = Join-Path $Evidence 'item2-stdout.log'
    $stderr2 = Join-Path $Evidence 'item2-stderr.log'
    $activeWrapper = Start-Process -FilePath powershell.exe -PassThru `
        -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $wrapper) `
        -RedirectStandardOutput $stdout2 -RedirectStandardError $stderr2
    $null = $activeWrapper.Handle

    $proc1 = $null
    [void](Wait-Until {
        $script:proc1 = Find-ChildX0xdProcess $activeWrapper.Id
        $null -ne $script:proc1 -or $activeWrapper.HasExited
    } 60 100)
    if ($null -eq $proc1) { throw 'item 2: initial x0xd.exe did not start under wrapper' }
    $facts.item2_pid1 = $proc1.Id

    $exited1 = Wait-Until { $proc1.HasExited -or $activeWrapper.HasExited } 300 200
    $exit1 = if ($proc1.HasExited) { $proc1.ExitCode } else { -1 }
    Add-Check '2' "real apply ($BaseTag -> $TargetTag): x0xd exits 100 after flush" `
        ($exited1 -and $exit1 -eq 100) "pid=$($proc1.Id) exit=$exit1"

    $flushFile2 = Join-Path $data2 'upgrade-flush.json'
    $flushRec2 = $null
    if (Test-Path $flushFile2) {
        Copy-Item $flushFile2 (Join-Path $Evidence 'item2-upgrade-flush.json')
        $flushRec2 = Get-Content -Raw $flushFile2 | ConvertFrom-Json
    }
    $receipt2 = Get-JsonProp $flushRec2 'receipt_id'
    $rollback2 = Get-JsonProp $flushRec2 'rollback_reason'
    $noHold2 = -not (Test-Path (Join-Path $data2 'upgrade-flush-hold.json'))
    $noRb2 = -not (Test-Path (Join-Path $data2 'upgrade-flush-rollback.json'))
    Add-Check '2' 'acknowledged flush receipt persisted with UUID and no hold/rollback' `
        (-not [string]::IsNullOrWhiteSpace([string]$receipt2) -and $null -eq $rollback2 -and $noHold2 -and $noRb2) `
        "receipt_id=$receipt2 hold_absent=$noHold2 rollback_absent=$noRb2"

    $proc2 = $null
    [void](Wait-Until {
        $script:proc2 = Find-ChildX0xdProcess $activeWrapper.Id $proc1.Id
        $null -ne $script:proc2 -or $activeWrapper.HasExited
    } 120 200)
    $portFile2 = Join-Path $data2 'api.port'
    $health2 = $null
    if ($null -ne $proc2) {
        $facts.item2_pid2 = $proc2.Id
        [void](Wait-Until {
            if (-not (Test-Path $portFile2)) { return $false }
            $addr = (Get-Content -Raw $portFile2).Trim()
            $body = Get-HealthBody $addr
            if ($null -ne $body -and [string](Get-JsonProp $body 'version') -eq $targetVersion) {
                $script:health2 = $body
                return $true
            }
            return $false
        } 180 500)
    }
    $newX0xdHash = Get-FileSha256 $x0xd2
    $newX0xHash = Get-FileSha256 $x0x2
    $facts.item2_upgraded_x0xd_sha256 = $newX0xdHash
    $facts.item2_upgraded_x0x_sha256 = $newX0xHash
    $ver2 = [string](Get-JsonProp $health2 'version')
    Add-Check '2' "wrapper restarts into $TargetTag serving /health and both binaries updated" `
        ($null -ne $proc2 -and $ver2 -eq $targetVersion -and $newX0xdHash -ne $baseX0xdHash -and $newX0xHash -ne $baseX0xHash) `
        "pid2=$(if ($proc2) { $proc2.Id } else { 'none' }) health_version=$ver2 x0xd_changed=$($newX0xdHash -ne $baseX0xdHash) x0x_changed=$($newX0xHash -ne $baseX0xHash)"

    $stop2 = Stop-WrapperCleanly $activeWrapper $data2
    $activeWrapper = $null
    Add-Check '2' 'upgraded daemon stops cleanly with wrapper exit 0' `
        ($stop2.http -ge 200 -and $stop2.http -lt 300 -and $stop2.ended -and $stop2.exit_code -eq 0) `
        "shutdown HTTP $($stop2.http), wrapper exit $($stop2.exit_code)"

    # =========================================================================
    # Item 3: Real injected flush failure -> rollback, restore, exit 75, hold
    # =========================================================================
    $inst3 = 'accept1764rollback'
    $bin3 = Join-Path $Work 'item3-bin'
    $root3 = Join-Path $Work 'item3-root'
    $data3 = Join-Path $root3 'data'
    $ident3 = Join-Path $root3 'identity'
    New-Item -ItemType Directory -Force -Path $bin3, $data3, $ident3 | Out-Null
    Copy-Item $srcX0xd.FullName (Join-Path $bin3 'x0xd.exe')
    Copy-Item $srcX0x.FullName (Join-Path $bin3 'x0x.exe')
    $x0xd3 = Join-Path $bin3 'x0xd.exe'
    $x0x3 = Join-Path $bin3 'x0x.exe'
    $symlinkTarget = Join-Path $Work 'symlink-target.txt'
    'target' | Set-Content -Encoding ascii -Path $symlinkTarget

    Write-IsolatedUpgradeConfig $inst3 $data3 $ident3 $Repo (Join-Path $Evidence 'item3-config.toml')
    $auto3Log = Join-Path $Evidence 'item3-autostart.log'
    Invoke-Native { & $x0x3 autostart --name $inst3 *> $auto3Log }
    $auto3Exit = $LASTEXITCODE
    Invoke-Native { schtasks /Delete /TN x0xd /F *> $null }
    if ($auto3Exit -ne 0 -or -not (Test-Path $wrapper)) { throw "item 3 autostart failed (exit $auto3Exit)" }
    Copy-Item $wrapper (Join-Path $Evidence 'item3-wrapper.ps1')

    $stdout3 = Join-Path $Evidence 'item3-stdout.log'
    $stderr3 = Join-Path $Evidence 'item3-stderr.log'
    $activeWrapper = Start-Process -FilePath powershell.exe -PassThru `
        -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $wrapper) `
        -RedirectStandardOutput $stdout3 -RedirectStandardError $stderr3
    $null = $activeWrapper.Handle

    $rproc1 = $null
    [void](Wait-Until {
        $script:rproc1 = Find-ChildX0xdProcess $activeWrapper.Id
        $null -ne $script:rproc1 -or $activeWrapper.HasExited
    } 60 100)
    if ($null -eq $rproc1) { throw 'item 3: initial x0xd.exe did not start under wrapper' }
    $facts.item3_pid1 = $rproc1.Id

    # Wait until post-preflight staging begins (.x0x-upgrade-* created strictly
    # after ensure_ready), then drop a symlink in data_dir so sync_tree fails
    # after commit_stop.
    $tempSeen = Wait-Until {
        @(Get-ChildItem -Path $bin3 -Directory -Force -Filter '.x0x-upgrade-*' -ErrorAction SilentlyContinue).Count -gt 0 -or
        $rproc1.HasExited
    } 180 50
    $injectedLink = Join-Path $data3 'injected-flush-fail-link'
    $linkCreated = $false
    if ($tempSeen -and -not $rproc1.HasExited) {
        New-Item -ItemType SymbolicLink -Path $injectedLink -Target $symlinkTarget | Out-Null
        $linkCreated = Test-Path $injectedLink
    }
    Add-Check '3' 'injected symlink in data_dir after preflight (.x0x-upgrade-* seen)' `
        $linkCreated "temp_seen=$tempSeen link_created=$linkCreated"

    $rexited1 = Wait-Until { $rproc1.HasExited -or $activeWrapper.HasExited } 300 100
    $rexit1 = if ($rproc1.HasExited) { $rproc1.ExitCode } else { -1 }

    # Snapshot rollback & hold records immediately inside the wrapper's 5 s sleep
    # before PID 2 boots and runs clear_stale_records.
    $rbFile3 = Join-Path $data3 'upgrade-flush-rollback.json'
    $holdFile3 = Join-Path $data3 'upgrade-flush-hold.json'
    $flushFile3 = Join-Path $data3 'upgrade-flush.json'
    $rbRec3 = $null
    $holdRec3 = $null
    $flushRec3 = $null
    if (Test-Path $rbFile3) {
        Copy-Item $rbFile3 (Join-Path $Evidence 'item3-upgrade-flush-rollback.json')
        $rbRec3 = Get-Content -Raw $rbFile3 | ConvertFrom-Json
    }
    if (Test-Path $holdFile3) {
        Copy-Item $holdFile3 (Join-Path $Evidence 'item3-upgrade-flush-hold.json')
        $holdRec3 = Get-Content -Raw $holdFile3 | ConvertFrom-Json
    }
    if (Test-Path $flushFile3) {
        Copy-Item $flushFile3 (Join-Path $Evidence 'item3-upgrade-flush.json')
        $flushRec3 = Get-Content -Raw $flushFile3 | ConvertFrom-Json
    }
    $restoredX0xdHash = Get-FileSha256 $x0xd3
    $restoredX0xHash = Get-FileSha256 $x0x3
    # Remove the symlink before PID 2 starts so only upgrade-flush-hold.json
    # blocks re-apply on restart.
    if ($injectedLink -and (Test-Path $injectedLink)) {
        [System.IO.File]::Delete($injectedLink)
        $injectedLink = $null
    }

    Add-Check '3' 'injected flush failure exits 75 and restores both old binaries' `
        ($rexited1 -and $rexit1 -eq 75 -and $restoredX0xdHash -eq $baseX0xdHash -and $restoredX0xHash -eq $baseX0xHash) `
        "pid=$($rproc1.Id) exit=$rexit1 x0xd_restored=$($restoredX0xdHash -eq $baseX0xdHash) x0x_restored=$($restoredX0xHash -eq $baseX0xHash)"

    $rbReason = [string](Get-JsonProp $rbRec3 'rollback_reason')
    $rbReceipt = Get-JsonProp $rbRec3 'receipt_id'
    $flushReceipt3 = Get-JsonProp $flushRec3 'receipt_id'
    $heldVer = [string](Get-JsonProp $holdRec3 'held_version')
    $holdReason = [string](Get-JsonProp $holdRec3 'reason')
    Add-Check '3' 'rollback record and failed-upgrade hold written before restart' `
        ($null -ne $rbRec3 -and $null -eq $rbReceipt -and $rbReason.Contains('unverified symlink') -and
         $null -eq $flushReceipt3 -and $heldVer -eq $targetVersion -and $holdReason.Contains('unverified symlink')) `
        "rollback_reason=$rbReason held_version=$heldVer"

    $rproc2 = $null
    [void](Wait-Until {
        $script:rproc2 = Find-ChildX0xdProcess $activeWrapper.Id $rproc1.Id
        $null -ne $script:rproc2 -or $activeWrapper.HasExited
    } 120 200)
    $portFile3 = Join-Path $data3 'api.port'
    $health3 = $null
    if ($null -ne $rproc2) {
        $facts.item3_pid2 = $rproc2.Id
        [void](Wait-Until {
            if (-not (Test-Path $portFile3)) { return $false }
            $addr = (Get-Content -Raw $portFile3).Trim()
            $body = Get-HealthBody $addr
            if ($null -ne $body) {
                $script:health3 = $body
                return $true
            }
            return $false
        } 180 500)
    }
    $ver3 = [string](Get-JsonProp $health3 'version')
    $holdSeenInLog = Wait-Until {
        $txt = "$(Get-Content -Raw $stdout3 -ErrorAction SilentlyContinue)$(Get-Content -Raw $stderr3 -ErrorAction SilentlyContinue)"
        $txt.Contains('refusing to apply a release held by a failed acknowledged flush')
    } 90 500
    $rbCleared = -not (Test-Path $rbFile3)
    $holdKept = Test-Path $holdFile3
    $stillAlive = $null -ne $rproc2 -and -not $rproc2.HasExited
    Add-Check '3' "wrapper restarts on $BaseTag, clears rollback record, and holds $TargetTag" `
        ($ver3 -eq $baseVersion -and $rbCleared -and $holdKept -and $holdSeenInLog -and $stillAlive) `
        "pid2=$(if ($rproc2) { $rproc2.Id } else { 'none' }) health_version=$ver3 rollback_cleared=$rbCleared hold_kept=$holdKept hold_logged=$holdSeenInLog alive=$stillAlive"

    $stop3 = Stop-WrapperCleanly $activeWrapper $data3
    $activeWrapper = $null
    Add-Check '3' 'restored daemon stops cleanly with wrapper exit 0' `
        ($stop3.http -ge 200 -and $stop3.http -lt 300 -and $stop3.ended -and $stop3.exit_code -eq 0) `
        "shutdown HTTP $($stop3.http), wrapper exit $($stop3.exit_code)"
} finally {
    if ($null -ne $activeWrapper -and -not $activeWrapper.HasExited) {
        Stop-Process -Id $activeWrapper.Id -Force -ErrorAction SilentlyContinue
    }
    Get-Process -Name x0xd -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Invoke-Native { schtasks /Delete /TN x0xd /F *> $null }
    $global:LASTEXITCODE = 0
    if ($injectedLink -and (Test-Path $injectedLink)) {
        [System.IO.File]::Delete($injectedLink)
    }
}

$failed = @($checks | Where-Object { -not $_.pass }).Count
[ordered]@{ issue = 1764; scope = 'items-2-3-real-apply-rollback'; failed = $failed; facts = $facts; checks = $checks } |
    ConvertTo-Json -Depth 6 | Set-Content (Join-Path $Evidence 'summary.json')
if ($env:GITHUB_STEP_SUMMARY) {
    $lines = @('### Windows real supervised apply & rollback acceptance (#1764 items 2/3)', '', '| Item | Check | Result | Detail |', '|---|---|---|---|')
    foreach ($check in $checks) {
        $result = if ($check.pass) { 'PASS' } else { 'FAIL' }
        $lines += "| $($check.item) | $($check.check) | $result | $($check.detail.Replace('|', '/')) |"
    }
    $lines | Add-Content $env:GITHUB_STEP_SUMMARY
}
if ($failed -gt 0) {
    Write-Host "$failed check(s) failed"
    exit 1
}
Write-Host 'all real apply/rollback checks passed'
exit 0
