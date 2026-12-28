# Loaded only by the compile-only disposable-account qualification. Image facts
# are observations; they never exempt a process from the final zero census.
function Get-CompileImage([string]$Path, [string]$TargetProfile, [string]$Rustc) {
    $result = [ordered]@{ status = 'unverified'; root = 'unknown'; stage = 'path'; reason = 'invalid'; name = $null; vendor = $null; sha256 = $null }
    $imageHandle = $null
    try {
        if (![IO.Path]::IsPathFullyQualified($Path)) { return $result }
        $pathValue = [IO.Path]::GetFullPath($Path)
        $result.stage = 'roots'; $result.reason = 'failed'
        $installation = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion'
        $roots = [ordered]@{
            windows = [Environment]::GetFolderPath('Windows')
            'program-files' = $installation.ProgramFilesDir
            'program-files-x86' = $installation.'ProgramFilesDir (x86)'
            'rust-toolchain' = Split-Path $Rustc
            'fixture-profile' = $TargetProfile
        }
        foreach ($label in $roots.Keys) {
            $rootValue = $roots[$label]
            if ($rootValue -and $pathValue.StartsWith($rootValue.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
                $result.root = $label
                break
            }
        }
        # Do not open arbitrary paths learned from a process snapshot.
        if ($result.root -ceq 'unknown') { $result.reason = 'outside-roots'; return $result }
        $result.stage = 'read'; $result.reason = 'failed'
        $file = Get-Item -LiteralPath $pathValue
        if ($file.PSIsContainer) { $result.reason = 'not-file'; return $result }
        if ($file.Length -gt 128MB) { $result.reason = 'oversize'; return $result }
        $result.stage = 'physical'
        $ancestor = $file
        while ($null -ne $ancestor) {
            if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { $result.reason = 'reparse'; return $result }
            $ancestor = if ($ancestor -is [IO.DirectoryInfo]) { $ancestor.Parent } else { $ancestor.Directory }
        }
        # Deny writes/deletion while checking the public image. A process handle
        # stabilizes process identity; it does not stabilize its on-disk path.
        $result.stage = 'read'
        $imageHandle = [IO.File]::Open($pathValue, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        $result.stage = 'hash'
        $digest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($imageHandle)).ToLowerInvariant()
        $result.sha256 = $digest
        $result.stage = 'authenticode'
        $signature = Get-AuthenticodeSignature -LiteralPath $pathValue
        $verifiedMicrosoft = $signature.Status -eq 'Valid' -and $null -ne $signature.SignerCertificate -and
            $signature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) -cin
                @('Microsoft Corporation', 'Microsoft Windows', 'Microsoft Windows Publisher')
        $result.stage = 'identity'
        $originalName = $file.VersionInfo.OriginalFilename
        $after = Get-Item -LiteralPath $pathValue
        if ($after.Length -ne $file.Length -or $after.CreationTimeUtc -ne $file.CreationTimeUtc -or
            $after.LastWriteTimeUtc -ne $file.LastWriteTimeUtc) {
            $result.reason = 'changed'; return $result
        }
        $result.sha256 = $digest
        $result.status = 'digest-only'
        $result.stage = 'name'; $result.reason = 'not-matched'
        if ($pathValue -ieq $Rustc -and $file.Name -ieq 'rustc.exe') {
            $result.name = 'rustc.exe'; $result.vendor = 'rust-project'; $result.status = 'qualified-compiler'; $result.stage = 'complete'; $result.reason = 'none'
        } elseif ($result.root -cin @('windows', 'program-files', 'program-files-x86') -and
            $verifiedMicrosoft -and
            $file.Name -cmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.exe$' -and $originalName -ieq $file.Name) {
            # Publish only a signed public filename, never an arbitrary renamed
            # image. Unknown readable images retain a digest for comparison.
            $result.name = $file.Name.ToLowerInvariant(); $result.vendor = 'microsoft'; $result.status = 'verified-public'; $result.stage = 'complete'; $result.reason = 'none'
        }
        if ($result.status -ceq 'digest-only') {
            if ($result.root -cnotin @('windows', 'program-files', 'program-files-x86')) { $result.reason = 'non-public-root' }
            elseif (!$verifiedMicrosoft) {
                $result.stage = 'authenticode'; $result.reason = 'not-verified'
            }
        }
        return $result
    } catch { return $result }
    finally { if ($imageHandle) { $imageHandle.Dispose() } }
}

function Assert-CompileBudget([Diagnostics.Stopwatch]$Clock, [long]$Limit = 120000) {
    if ($Clock.ElapsedMilliseconds -ge $Limit) { throw 'The compile-only observation exhausted its available budget.' }
}

function Get-CompileProcessSnapshot([int]$ProcessId) {
    try { Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessId" }
    catch { throw 'Compile census could not read the held process snapshot.' }
}

function Read-CompileWitnesses([string]$Path, [string]$Sid, [string]$SourceSha256) {
    try {
        $file = Get-Item -LiteralPath $Path
        if ($file -isnot [IO.FileInfo] -or $file.Length -gt 32KB -or
            ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Invalid witness file.' }
        Assert-Owned $Path $Sid
        $map = Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json
        if ($map.schema -cne 'windows-compile-identities-v1' -or $map.sid -cne $Sid -or
            $map.sourceSha256 -cne $SourceSha256 -or $map.startedTicks -isnot [long] -or
            $map.startedTicks -le 0 -or $map.startedTicks -ge [datetime]::MaxValue.Ticks -or
            $map.identities.Count -gt 64) { throw 'Invalid witness header.' }
        $known = @{}
        $ordinals = [Collections.Generic.HashSet[int]]::new()
        foreach ($item in $map.identities) {
            if ($item.id -isnot [long] -and $item.id -isnot [int]) { throw 'Invalid witness ordinal.' }
            if ($item.id -lt 1 -or $item.id -gt 64 -or !$ordinals.Add([int]$item.id) -or
                ($item.processId -isnot [long] -and $item.processId -isnot [int]) -or
                $item.processId -le 0 -or $item.processId -gt [int]::MaxValue -or
                $item.bornTicks -isnot [long] -or $item.bornTicks -le 0 -or
                $item.bornTicks -ge [datetime]::MaxValue.Ticks -or
                $item.firstStage -cnotin @('before-compile', 'after-compile', 'after-host-owner')) {
                throw 'Invalid witness identity.'
            }
            $key = [string]$item.processId + ':' + $item.bornTicks
            if ($known.ContainsKey($key)) { throw 'Duplicate witness identity.' }
            $known[$key] = $item
        }
        if ($ordinals.Count -ne $known.Count -or
            ($known.Count -gt 0 -and ($ordinals | Measure-Object -Maximum).Maximum -ne $known.Count)) {
            throw 'Noncontiguous witness ordinals.'
        }
        return [pscustomobject]@{
            Started = [datetime]::new($map.startedTicks, [DateTimeKind]::Utc); Known = $known
        }
    } catch { throw 'The private compile identity record could not be verified.' }
}

function Write-CompileCensus([string]$Sid, [string]$Phase, [datetime]$Started, [hashtable]$Known,
    [string]$TargetProfile, [string]$Rustc, [Diagnostics.Process]$Compiler, [Diagnostics.Stopwatch]$Clock, [long]$Limit = 120000) {
    Assert-CompileBudget $Clock $Limit
    try { $items = @(Get-AccountProcesses $Sid) }
    catch { throw 'Compile census could not read the account process inventory.' }
    if ($items.Count -gt 64) { throw 'Compile census exceeded its identity bound.' }
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $items) {
        Assert-CompileBudget $Clock $Limit
        $held = $null
        try {
            try {
                $held = [Diagnostics.Process]::GetProcessById([int]$item.ProcessId)
                $null = $held.Handle
            } catch {
                $current = Get-CompileProcessSnapshot $item.ProcessId
                if (!$current) { continue }
                throw 'Compile census could not hold an observed process.'
            }
            $current = Get-CompileProcessSnapshot $item.ProcessId
            if ($held.HasExited) { continue }
            if (!$current -or $current.CreationDate -isnot [datetime] -or $current.CreationDate -ne $item.CreationDate) {
                throw 'Compile census creation identity changed.'
            }
            try { $owner = Invoke-CimMethod -InputObject $current -MethodName GetOwnerSid }
            catch {
                if ($held.HasExited) { continue }
                throw 'Compile census could not verify the held process owner.'
            }
            if ($held.HasExited) { continue }
            if ($owner.ReturnValue -ne 0 -or $owner.Sid -cne $Sid) { throw 'Compile census ownership changed.' }
            $image = Get-CompileImage $current.ExecutablePath $TargetProfile $Rustc
            $again = Get-CompileProcessSnapshot $item.ProcessId
            if ($held.HasExited) { continue }
            if (!$again -or $again.CreationDate -ne $current.CreationDate -or $again.ExecutablePath -ine $current.ExecutablePath) {
                throw 'Compile census image identity changed.'
            }
            try { $owner = Invoke-CimMethod -InputObject $again -MethodName GetOwnerSid }
            catch {
                if ($held.HasExited) { continue }
                throw 'Compile census could not reverify the held process owner.'
            }
            if ($held.HasExited) { continue }
            if ($owner.ReturnValue -ne 0 -or $owner.Sid -cne $Sid) { throw 'Compile census final ownership changed.' }
            $key = [string]$item.ProcessId + ':' + $current.CreationDate.ToUniversalTime().Ticks
            if (!$Known.ContainsKey($key)) {
                if ($Known.Count -ge 64) { throw 'Compile census exceeded its cumulative identity bound.' }
                $Known[$key] = [pscustomobject]@{
                    id = $Known.Count + 1; firstStage = $Phase
                    processId = [int]$item.ProcessId; bornTicks = $current.CreationDate.ToUniversalTime().Ticks
                }
            }
            $parent = 'unverified'
            if ($current.ParentProcessId -eq $PID -and $current.CreationDate.ToUniversalTime() -ge $Started) {
                $parent = 'probe-launcher'
            } elseif ($Compiler -and $current.ParentProcessId -eq $Compiler.Id -and $Compiler.HasExited -and
                $current.CreationDate.ToUniversalTime() -ge $Compiler.StartTime.ToUniversalTime() -and
                $current.CreationDate.ToUniversalTime() -le $Compiler.ExitTime.ToUniversalTime()) {
                # The actual compiler handle stays open across all snapshots.
                # Its lifetime, not a supplied PID tuple, binds this relation.
                $parent = 'witnessed-compiler'
            }
            $rows.Add(@{
                id = $Known[$key].id; firstStage = $Known[$key].firstStage
                birthOffsetMs = [long]($current.CreationDate.ToUniversalTime() - $Started).TotalMilliseconds
                parent = $parent; image = $image
            })
        } finally { if ($held) { $held.Dispose() } }
    }
    Assert-CompileBudget $Clock $Limit
    Write-Output ('[windows-compile-processes] ' + (@{
        schema = 'windows-compile-processes-v1'; stage = $Phase; count = $rows.Count; processes = @($rows)
    } | ConvertTo-Json -Depth 6 -Compress))
}

function Invoke-CompileProbe([string]$Gateway, [string]$Root, [string]$TargetProfile,
    [string]$Sid, [string]$Rustc, [string]$SourceSha256) {
    $started = [datetime]::UtcNow
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $known = @{}
    $compiler = $null
    $ownerProbe = $null
    try {
        $archive = Join-Path $Gateway '.qualification/gateway-source.zip'
        if ($SourceSha256 -cnotmatch '^[a-f0-9]{64}$' -or
            (Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash.ToLowerInvariant() -cne $SourceSha256) {
            throw 'Pinned compile fixture archive digest mismatch.'
        }
        $source = Join-Path $Root 'compile-source'
        [IO.Compression.ZipFile]::ExtractToDirectory($archive, $source)
        $fixtureFiles = @('test/fixtures/mxc-autoreview-git.rs', 'test/fixtures/mxc-autoreview-owner.rs')
        $files = @(Get-ChildItem -LiteralPath $source -File -Recurse)
        if ($files.Count -ne $fixtureFiles.Count) { throw 'Unexpected compile fixture archive inventory.' }
        foreach ($relative in $fixtureFiles) {
            $path = Join-Path $source $relative
            Assert-Owned $path $Sid
            if ((Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash -cne
                (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $Gateway $relative)).Hash) {
                throw 'Pinned compile fixture bytes changed during extraction.'
            }
        }
        $workspace = Join-Path $Root 'compile-workspace'
        New-Item -ItemType Directory -Path $workspace | Out-Null
        New-Item -ItemType Directory -Path (Join-Path $workspace '.git') | Out-Null
        Assert-Owned $source $Sid
        Assert-Owned $workspace $Sid
        Assert-Owned (Join-Path $workspace '.git') $Sid
        $helper = Join-Path $workspace 'git-capture-probe.exe'
        Write-CompileCensus $Sid 'before-compile' $started $known $TargetProfile $Rustc $null $clock
        $start = [Diagnostics.ProcessStartInfo]::new()
        $start.FileName = $Rustc
        $start.WorkingDirectory = $source
        $start.UseShellExecute = $false
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        foreach ($argument in @('--edition=2021', '--target', 'aarch64-pc-windows-msvc',
            (Join-Path $source $fixtureFiles[0]), '-o', $helper)) { $start.ArgumentList.Add($argument) }
        Assert-CompileBudget $clock
        $compiler = [Diagnostics.Process]::Start($start)
        $null = $compiler.Handle
        if ($compiler.StartTime -isnot [datetime]) { throw 'The held compiler has no verifiable birth time.' }
        $compilerOut = $compiler.StandardOutput.ReadToEndAsync()
        $compilerError = $compiler.StandardError.ReadToEndAsync()
        if (!$compiler.WaitForExit([int][Math]::Max(0, 120000 - $clock.ElapsedMilliseconds))) {
            throw 'The exact Rust fixture compiler did not settle within its case budget.'
        }
        Write-CompileCensus $Sid 'after-compile' $started $known $TargetProfile $Rustc $compiler $clock
        if ($compiler.ExitCode -ne 0) { throw 'The exact Rust fixture compilation failed.' }
        Assert-Owned $helper $Sid
        $start = [Diagnostics.ProcessStartInfo]::new()
        $start.FileName = $helper
        $start.WorkingDirectory = $workspace
        $start.UseShellExecute = $false
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $start.ArgumentList.Add('--host-owner')
        $ownerProbe = [Diagnostics.Process]::Start($start)
        $null = $ownerProbe.Handle
        $ownerOut = $ownerProbe.StandardOutput.ReadToEndAsync()
        $ownerError = $ownerProbe.StandardError.ReadToEndAsync()
        if (!$ownerProbe.WaitForExit([int][Math]::Max(0, [Math]::Min(10000, 120000 - $clock.ElapsedMilliseconds)))) {
            throw 'The compiled ownership control exceeded its existing ten-second bound.'
        }
        Write-CompileCensus $Sid 'after-host-owner' $started $known $TargetProfile $Rustc $compiler $clock
        foreach ($capture in @($compilerOut, $compilerError, $ownerOut, $ownerError)) {
            if (!$capture.Wait([int][Math]::Max(0, [Math]::Min(1000, 120000 - $clock.ElapsedMilliseconds))) -or
                $capture.GetAwaiter().GetResult().Length -gt 32KB) {
                throw 'A compile fixture output pipe did not settle within its bound.'
            }
        }
        $ownerLines = @($ownerOut.GetAwaiter().GetResult().Trim() -split '\r?\n')
        if ($ownerProbe.ExitCode -ne 0 -or $ownerError.GetAwaiter().GetResult().Length -ne 0 -or
            $ownerLines.Count -ne 2 -or
            ($ownerLines -join '|') -cne 'host-source current-user|host-gitdir current-user') {
            throw 'The compiled fixture did not prove both child-created ownership roots.'
        }
        $compilerImage = Get-CompileImage $Rustc $TargetProfile $Rustc
        $helperDigest = (Get-FileHash -Algorithm SHA256 -LiteralPath $helper).Hash.ToLowerInvariant()
        # Private identity transport connects the parent's final held census to
        # these phase ordinals. PID/SID/path values never enter the public rows.
        @{
            schema = 'windows-compile-identities-v1'; sid = $Sid; sourceSha256 = $SourceSha256
            startedTicks = $started.Ticks; identities = @($known.Values | Sort-Object id)
        } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $Root 'compile-identities.json')
        Assert-CompileBudget $clock
        Write-Output ('[windows-compile-fixture] ' + (@{
            schema = 'windows-compile-fixture-v1'; compiled = $true; hostOwner = $true
            target = 'aarch64-pc-windows-msvc'; edition = '2021'; sourceSha256 = $SourceSha256
            helperSha256 = $helperDigest
            compiler = $compilerImage
            compilerExit = $compiler.ExitCode; ownerExit = $ownerProbe.ExitCode; elapsedMs = $clock.ElapsedMilliseconds
        } | ConvertTo-Json -Compress))
    } finally {
        # Never stop a process here to manufacture a zero census. The parent
        # owns the original deadline, strict join, and exact-SID failure cleanup.
        if ($ownerProbe) { $ownerProbe.Dispose() }
        if ($compiler) { $compiler.Dispose() }
    }
}
