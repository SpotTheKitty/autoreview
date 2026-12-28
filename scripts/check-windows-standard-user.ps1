# Runs only in the disposable windows-11-arm workflow VM. Public runtime inputs
# stay in the job workspace; the standard account creates every mutable fixture.
[CmdletBinding(DefaultParameterSetName = 'Full')]
param(
    [Parameter(Mandatory)][string]$Gateway,
    [Parameter(Mandatory, ParameterSetName = 'Full')][string]$Skill,
    [Parameter(Mandatory, ParameterSetName = 'GitOnly')][switch]$GitOnly,
    [Parameter(Mandatory, ParameterSetName = 'CompileProbe')][switch]$CompileProbe,
    [Parameter(Mandatory, ParameterSetName = 'PrebuiltProbe')][switch]$PrebuiltProbe,
    [Parameter(Mandatory, ParameterSetName = 'PublicCli')][switch]$PublicCli,
    [Parameter(Mandatory, ParameterSetName = 'RegistryCapture')][switch]$RegistryCapture,
    [Parameter(Mandatory, ParameterSetName = 'SdkPathProbe')][switch]$SdkPathProbe,
    [Parameter(Mandatory, ParameterSetName = 'SdkPathProbe')][string]$SdkRoot,
    [Parameter(Mandatory)][string]$Node,
    [Parameter(Mandatory)][string]$Git,
    [Parameter(Mandatory, ParameterSetName = 'Full')]
    [Parameter(Mandatory, ParameterSetName = 'GitOnly')]
    [Parameter(Mandatory, ParameterSetName = 'CompileProbe')]
    [Parameter(Mandatory, ParameterSetName = 'PrebuiltProbe')][string]$Rustc,
    [switch]$Child,
    [string]$ExpectedSid,
    [string]$RunName,
    [string]$SourceSha256,
    [string]$GitProbeReceiptSha256
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
Set-StrictMode -Version Latest
$gatewayRevision = if ($SdkPathProbe) {
    'f5223077b906a3e4fd1d3c6271069d950a15c8ec'
} elseif ($PrebuiltProbe) {
    '9ab19dddc235fa656544e91ca7cfcfd150c2ff75'
} elseif ($CompileProbe) {
    '51b5aea6ab8740cca701894304f44a79f169e20e'
} elseif ($GitOnly) {
    'e31464527161671f91eb24b19b843bda7966460e'
} elseif ($PublicCli) {
    '85b5dee8c686336a1fb9c2aa75441af87fe99f6a'
} elseif ($RegistryCapture) {
    '2d4f0b31a0611b1cad9e67593824b4a0639ff942'
} else {
    '9ab19dddc235fa656544e91ca7cfcfd150c2ff75'
}
$guestRevision = '6a408add31464991b80ac0034fdb5a35e63b00a8'
$full = !$GitOnly -and !$SdkPathProbe -and !$PublicCli -and !$RegistryCapture -and !$CompileProbe -and !$PrebuiltProbe
$needsRust = $full -or $GitOnly -or $CompileProbe -or $PrebuiltProbe
$usesPrebuilt = $full -or $PrebuiltProbe
$suite = if ($PrebuiltProbe) { 'standard-user-prebuilt' } elseif ($CompileProbe) { 'standard-user-compile' } elseif ($SdkPathProbe) { 'standard-user-sdk-path' } elseif ($GitOnly) { 'standard-user-git' } elseif ($PublicCli) { 'standard-user-cli' } elseif ($RegistryCapture) { 'standard-user-registry' } else { 'standard-user' }
$usedGuest = if ($full) { $guestRevision } else { $null }
$testPaths = @('test/e2e/mxc-autoreview-git.live.test.ts')
$expected = @('checks Git ownership for host and guest-created worktrees inside Windows MXC')
if ($full) {
    $testPaths = @('test/e2e/mxc-autoreview-duplex.live.test.ts') + $testPaths
    $expected = @('runs the installed Rust guest through Windows MXC with caller model and cancellation policy') + $expected
}
if ($SdkPathProbe -or $CompileProbe -or $PrebuiltProbe) { $expected = @() }
if ($PublicCli) {
    $testPaths = @('src/commands/agent-exec-sandbox-interrupt.windows.live.test.ts')
    $expected = @('waits for slow sandbox disposal after attached Ctrl+C with the public Windows release CLI')
}
if ($RegistryCapture) {
    $testPaths = @('test/e2e/mxc-registry-capture.live.test.ts')
    $expected = @('retires the managed Windows MXC registry capture')
}

function Assert-Owned([string]$Path, [string]$Sid) {
    $owner = (Get-Acl -LiteralPath $Path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($owner -cne $Sid) { throw "The standard account must own $Path." }
}

function Get-AccountProcesses([string]$Sid) {
    foreach ($item in Get-CimInstance Win32_Process) {
        try {
            $owner = Invoke-CimMethod -InputObject $item -MethodName GetOwnerSid
        } catch {
            $current = Get-CimInstance Win32_Process -Filter "ProcessId=$($item.ProcessId)"
            if (!$current -or $current.CreationDate -ne $item.CreationDate) { continue }
            throw
        }
        if ($owner.ReturnValue -eq 0 -and $owner.Sid -ceq $Sid) { $item }
    }
}

function Join-AccountProcesses([string]$Sid, [System.Diagnostics.Stopwatch]$Clock, [int]$OperationLimit) {
    # Parent exit is not descendant settlement. Join only held, revalidated
    # identities, within both the original operation budget and cleanup's 20s cap.
    $started = $Clock.ElapsedMilliseconds
    $deadline = [Math]::Min([long]$OperationLimit, $started + 20000)
    $records = [System.Collections.Generic.List[object]]::new()
    $seen = @{}
    $summary = [ordered]@{
        schema = 'windows-standard-user-settlement-v1'; outcome = 'identity-unverified'
        budgetMs = [Math]::Max(0, $deadline - $started); elapsedMs = 0
        firstCensus = 0; censuses = 0; witnessed = 0; alreadyGone = 0; naturalExits = 0; remaining = $null
        images = [ordered]@{ node = 0; powershell = 0; console = 0; git = 0; rust = 0; guest = 0; mxc = 0; other = 0 }
        parents = [ordered]@{ witnessed = 0; unverified = 0 }
    }
    try {
        while ($true) {
            if ($Clock.ElapsedMilliseconds -gt $deadline) {
                $summary.outcome = 'deadline'
                throw 'Standard-user natural settlement exceeded its existing budget.'
            }
            $census = @(Get-AccountProcesses $Sid)
            if ($summary.censuses -eq 0) { $summary.firstCensus = $census.Count }
            $summary.censuses++
            $summary.remaining = $null
            $active = [System.Collections.Generic.List[object]]::new()
            foreach ($item in $census) {
                if ($item.CreationDate -isnot [datetime] -or $item.ProcessId -le 0) {
                    throw 'A standard-user process has an unverifiable creation identity.'
                }
                $processId = [int]$item.ProcessId
                if ($seen.ContainsKey($processId)) {
                    $record = $seen[$processId]
                    if ($record.Born -ne $item.CreationDate) { throw 'A witnessed process identity was replaced.' }
                    if ($record.Process.HasExited) { continue }
                    $held = $record.Process
                } else {
                    if ($records.Count -ge 64) { throw 'Too many standard-user process identities to settle.' }
                    $held = $null
                    try {
                        $held = [System.Diagnostics.Process]::GetProcessById($processId)
                        $null = $held.Handle
                    } catch {
                        if ($held) { $held.Dispose() }
                        $current = Get-CimInstance Win32_Process -Filter "ProcessId=$processId"
                        if (!$current) { $summary.alreadyGone++; continue }
                        throw 'A standard-user process could not be held for identity verification.'
                    }
                    $record = [pscustomobject]@{ Process = $held; Born = $item.CreationDate }
                    $records.Add($record)
                    $seen[$processId] = $record
                }
                $current = Get-CimInstance Win32_Process -Filter "ProcessId=$processId"
                if (!$current) {
                    if ($held.HasExited) { $summary.alreadyGone++; continue }
                    throw 'A held standard-user process could not be located.'
                }
                if ($current.CreationDate -ne $record.Born) { throw 'A witnessed process identity was replaced.' }
                try {
                    $owner = Invoke-CimMethod -InputObject $current -MethodName GetOwnerSid
                } catch {
                    if ($held.HasExited -and !(Get-CimInstance Win32_Process -Filter "ProcessId=$processId")) {
                        $summary.alreadyGone++; continue
                    }
                    throw 'A held standard-user process owner could not be verified.'
                }
                if ($held.HasExited) { $summary.alreadyGone++; continue }
                if ($owner.ReturnValue -ne 0 -or $owner.Sid -cne $Sid) {
                    throw 'A held process no longer has the verified standard-user identity.'
                }
                $image = switch -Exact ($current.Name.ToLowerInvariant()) {
                    'node.exe' { 'node' }; 'pwsh.exe' { 'powershell' }
                    'conhost.exe' { 'console' }; 'openconsole.exe' { 'console' }
                    'git.exe' { 'git' }; 'rustc.exe' { 'rust' }; 'cargo.exe' { 'rust' }
                    'autoreview.exe' { 'guest' }; 'wxc-exec.exe' { 'mxc' }; default { 'other' }
                }
                $summary.images[$image]++
                $parent = $records | Where-Object {
                    $_.Process.Id -eq $current.ParentProcessId -and $_.Born -le $current.CreationDate -and !$_.Process.HasExited
                } | Select-Object -First 1
                if ($parent) { $summary.parents.witnessed++ } else { $summary.parents.unverified++ }
                $summary.witnessed++
                $active.Add($held)
            }
            $summary.remaining = $active.Count
            if ($Clock.ElapsedMilliseconds -gt $deadline) {
                $summary.outcome = 'deadline'
                throw 'Standard-user natural settlement exceeded its existing budget.'
            }
            if ($active.Count -eq 0) {
                if ($census.Count -eq 0) {
                    $summary.outcome = 'settled'
                    break
                }
                continue
            }
            foreach ($held in $active) {
                $remainingMs = [Math]::Max(0, $deadline - $Clock.ElapsedMilliseconds)
                if (!$held.WaitForExit([int]$remainingMs)) {
                    $summary.outcome = 'still-running'
                    throw 'Standard-user processes remained after the bounded natural-exit join.'
                }
                $summary.naturalExits++
                $summary.remaining--
            }
            # A new same-SID process may have appeared while a witnessed parent
            # retired. A fresh verified census, not the old handle set, admits success.
        }
    } finally {
        $summary.elapsedMs = $Clock.ElapsedMilliseconds - $started
        Write-Output ('[windows-standard-user-settlement] ' + ($summary | ConvertTo-Json -Depth 4 -Compress))
        foreach ($record in $records) { $record.Process.Dispose() }
    }
}

function Test-AccountProcessSettlement([System.Diagnostics.ProcessStartInfo]$Start, [string]$Sid,
    [System.Diagnostics.Stopwatch]$Clock, [int]$OperationLimit) {
    function Get-ControlBirth([System.Diagnostics.Process]$Control) {
        $first = Get-CimInstance Win32_Process -Filter "ProcessId=$($Control.Id)"
        if (!$first -or $first.CreationDate -isnot [datetime]) { throw 'The control has no creation identity.' }
        $owner = Invoke-CimMethod -InputObject $first -MethodName GetOwnerSid
        $second = Get-CimInstance Win32_Process -Filter "ProcessId=$($Control.Id)"
        if ($Control.HasExited -or !$second -or $first.CreationDate -ne $second.CreationDate -or
            $owner.ReturnValue -ne 0 -or $owner.Sid -cne $Sid) {
            throw 'The held control does not have a stable standard-user identity.'
        }
        return $first.CreationDate
    }
    $arguments = @($Start.ArgumentList)
    try {
        $Start.RedirectStandardInput = $true
        foreach ($kind in @('natural', 'persistent')) {
            $Start.ArgumentList.Clear()
            $command = if ($kind -ceq 'natural') {
                "[Console]::Out.WriteLine('ready'); Start-Sleep -Seconds 5; exit 0"
            } else {
                "[Console]::Out.WriteLine('ready'); [void][Console]::In.ReadLine(); exit 0"
            }
            foreach ($argument in @('-NoLogo', '-NoProfile', '-NonInteractive', '-Command', $command)) {
                $Start.ArgumentList.Add($argument)
            }
            $control = $null
            try {
                $control = [System.Diagnostics.Process]::Start($Start)
                $null = $control.Handle
                $ready = $control.StandardOutput.ReadLineAsync()
                $errors = $control.StandardError.ReadToEndAsync()
                $remaining = [Math]::Max(0, [Math]::Min(5000, $OperationLimit - $Clock.ElapsedMilliseconds))
                if (!$ready.Wait([int]$remaining) -or $ready.GetAwaiter().GetResult() -cne 'ready') {
                    throw 'The task-owned settlement control did not become ready.'
                }
                $output = $control.StandardOutput.ReadToEndAsync()
                $birth = Get-ControlBirth $control
                $rows = [System.Collections.Generic.List[string]]::new()
                $rejected = $false
                $limit = if ($kind -ceq 'persistent') {
                    [Math]::Min($OperationLimit, $Clock.ElapsedMilliseconds + 5000)
                } else { $OperationLimit }
                try {
                    Join-AccountProcesses $Sid $Clock $limit | ForEach-Object { $rows.Add($_) }
                } catch { $rejected = $true }
                if ($rows.Count -ne 1 -or !$rows[0].StartsWith('[windows-standard-user-settlement] ')) {
                    throw 'Missing task-owned settlement control receipt.'
                }
                $result = $rows[0].Substring('[windows-standard-user-settlement] '.Length) | ConvertFrom-Json
                if ($result.witnessed -lt 1) { throw 'The settlement control did not witness a live identity.' }
                if ($kind -ceq 'natural') {
                    if ($rejected -or $result.outcome -cne 'settled' -or $result.naturalExits -lt 1 -or $result.remaining -ne 0) {
                        throw 'The task-owned natural exit control did not settle.'
                    }
                } else {
                    if (!$rejected -or $result.outcome -cne 'still-running' -or $control.HasExited -or
                        (Get-ControlBirth $control) -ne $birth) {
                        throw 'The task-owned persistent control did not retain its expected refusal.'
                    }
                    # Release only this fixture's input; the production join never
                    # signals or kills a process to manufacture a successful result.
                    $control.StandardInput.Close()
                    $remaining = [Math]::Max(0, [Math]::Min(5000, $OperationLimit - $Clock.ElapsedMilliseconds))
                    if (!$control.WaitForExit([int]$remaining)) { throw 'The released control did not exit.' }
                    Join-AccountProcesses $Sid $Clock $OperationLimit | Out-Null
                }
                if (!$control.HasExited -or $control.ExitCode -ne 0 -or !$output.Wait(1000) -or !$errors.Wait(1000) -or
                    $output.GetAwaiter().GetResult().Length -ne 0 -or $errors.GetAwaiter().GetResult().Length -ne 0) {
                    throw 'The task-owned settlement control did not close cleanly.'
                }
                Write-Output ('[windows-standard-user-control] ' + (@{
                    schema = 'windows-standard-user-control-v1'; control = $kind
                    witnessed = $result.witnessed; naturalExits = $result.naturalExits
                    expectedOutcome = $result.outcome; released = $true
                } | ConvertTo-Json -Compress))
            } finally {
                if ($control) {
                    try { $control.StandardInput.Close() } catch { }
                    $control.Dispose()
                }
            }
        }
    } finally {
        $Start.RedirectStandardInput = $false
        $Start.ArgumentList.Clear()
        foreach ($argument in $arguments) { $Start.ArgumentList.Add($argument) }
    }
}

if ($Child) {
    try {
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
        if ($identity.User.Value -cne $ExpectedSid -or $identity.IsSystem -or
            $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Expected the fresh non-administrator account token.'
        }
        if ($RunName -cnotmatch '^mxc-standard-[a-f0-9]{12}$') { throw 'Invalid run identity.' }
        # LoadUserProfile supplies this environment. Never inherit the runner's
        # profile, authentication variables, or guessed C:\Users path.
        $targetProfile = [Environment]::GetFolderPath('UserProfile')
        if (!$targetProfile -or $env:USERPROFILE -ine $targetProfile) { throw 'Target profile was not loaded.' }
        $loaded = @(Get-CimInstance Win32_UserProfile -Filter "SID='$ExpectedSid'")
        if ($loaded.Count -ne 1 -or !$loaded[0].Loaded -or $loaded[0].LocalPath -ine $targetProfile) {
            throw 'Loaded profile does not match the exact test SID.'
        }
        Write-Output "Fixture PowerShell $($PSVersionTable.PSVersion), $([System.Runtime.InteropServices.RuntimeInformation]::FrameworkDescription)."
        # The hosted image publishes these cache locations in Machine scope.
        # Check their provenance, then remove them before admitting project code.
        foreach ($name in @('RUNNER_TOOL_CACHE', 'ACTIONS_RUNNER_ACTION_ARCHIVE_CACHE')) {
            $value = [Environment]::GetEnvironmentVariable($name, 'Process')
            if ($null -eq $value) { continue }
            $machine = [Environment]::GetEnvironmentVariable($name, 'Machine')
            if ([string]::IsNullOrEmpty($machine) -or $value -cne $machine) {
                throw 'Public runner metadata does not match its machine-scoped value.'
            }
            # PowerShell 7.5+ binds $null to an empty string for this .NET
            # setter. Delete through Env: and prove the name is absent.
            Remove-Item -LiteralPath "Env:$name"
            if (Test-Path -LiteralPath "Env:$name") { throw 'Public machine metadata removal failed.' }
            Write-Output "Removed verified public machine metadata: $name."
        }
        if (@(Get-ChildItem Env: | Where-Object {
            $_.Name -match '^(GITHUB_|ACTIONS_|RUNNER_|GH_TOKEN$|GITHUB_TOKEN$|OPENAI_API_KEY$|FLEET_)'
        }).Count -ne 0) { throw 'Runner or credential environment reached the standard account.' }

        $root = Join-Path $targetProfile $RunName
        New-Item -ItemType Directory -Path $root | Out-Null
        $temporary = Join-Path $root 'temp'
        New-Item -ItemType Directory -Path $temporary | Out-Null
        Assert-Owned $root $ExpectedSid
        Assert-Owned $temporary $ExpectedSid
        $env:TEMP = $temporary
        $env:TMP = $temporary
        $env:HOME = $targetProfile
        $bin = Join-Path $root 'bin'
        New-Item -ItemType Directory -Path $bin | Out-Null
        $env:PATH = @(
            $bin,
            (Split-Path $Node), (Split-Path $Git)
            if ($needsRust -and !$usesPrebuilt) { Split-Path $Rustc }
            $PSHOME,
            "$env:SystemRoot\System32", $env:SystemRoot, "$env:SystemRoot\System32\Wbem"
        ) -join ';'
        if ($SdkPathProbe) {
            if ((& $Node -p 'process.arch') -cne 'arm64' -or (& $Node --version) -cne 'v24.24.0') {
                throw 'The pinned ARM64 Node is required.'
            }
            $report = Join-Path $root 'sdk-path.json'
            & $Node (Join-Path $PSScriptRoot 'check-windows-mxc-sdk-path.mjs') `
                --sdk-root $SdkRoot --temp-parent $temporary --report $report `
                --powershell (Join-Path $PSHOME 'pwsh.exe')
            if ($LASTEXITCODE -ne 0) { throw "SDK path diagnostic exited $LASTEXITCODE." }
            Assert-Owned $report $ExpectedSid
            if ((Get-Item -LiteralPath $report).Length -gt 16KB) { throw 'Unexpectedly large SDK diagnostic report.' }
            $probe = Get-Content -Raw -LiteralPath $report | ConvertFrom-Json
            if ($probe.schema -cne 'mxc-sdk-path-v2' -or $probe.sdkVersion -cne '0.9.0' -or
                $probe.node -cne '24.24.0' -or $probe.arch -cne 'arm64' -or !$probe.sameFile -or
                $probe.compactDisposition -cne 'compact-layout-ready') {
                throw 'The SDK path diagnostic did not establish a resolved same-file control.'
            }
            @{
                sid = $ExpectedSid; suite = $suite; gateway = $gatewayRevision; guest = $usedGuest
                passed = 0; skipped = 0; probe = $probe
            } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $root 'result.json')
            Write-Output "Completed SDK path diagnostic: $($probe.compactDisposition)."
            exit 0
        }
        if ($PrebuiltProbe) {
            . (Join-Path $PSScriptRoot 'check-windows-prebuilt-git.ps1')
            $GitProbeReceipt = Read-PrebuiltGitReceipt $Gateway $GitProbeReceiptSha256
            Invoke-PrebuiltGitProbe $Gateway $root $ExpectedSid $Node $SourceSha256 $GitProbeReceipt
            $prebuilt = $GitProbeReceipt | ConvertFrom-Json
            @{
                sid = $ExpectedSid; suite = $suite; gateway = $gatewayRevision; guest = $usedGuest
                passed = 0; skipped = 0; prebuilt = $true; hostOwner = $true
                executableSha256 = $prebuilt.executableSha256
            } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $root 'result.json')
            exit 0
        }
        if ($CompileProbe) {
            . (Join-Path $PSScriptRoot 'check-windows-compile-processes.ps1')
            Invoke-CompileProbe -Gateway $Gateway -Root $root -TargetProfile $targetProfile `
                -Sid $ExpectedSid -Rustc $Rustc -SourceSha256 $SourceSha256
            @{
                sid = $ExpectedSid; suite = $suite; gateway = $gatewayRevision; guest = $usedGuest
                passed = 0; skipped = 0; compiled = $true; hostOwner = $true
            } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $root 'result.json')
            Write-Output 'Completed the exact Rust Git fixture compile and host ownership control.'
            exit 0
        }
        if ($full -or $GitOnly) {
            $env:OPENCLAW_E2E_MXC = '1'
            $env:OPENCLAW_E2E_MXC_AUTOREVIEW_GIT = '1'
        }
        if ($full) {
            $env:OPENCLAW_E2E_MXC_AUTOREVIEW = '1'
            $env:OPENCLAW_E2E_AUTOREVIEW_SKILL = $Skill
        }
        if ($RegistryCapture) { $env:OPENCLAW_E2E_MXC_REGISTRY_CAPTURE = '1' }
        $env:OPENCLAW_VITEST_RUNTIME = 'node'
        $env:CI = '1'
        $env:NO_COLOR = '1'
        $archive = Join-Path $Gateway '.qualification/gateway-source.zip'
        if ($SourceSha256 -cnotmatch '^[a-f0-9]{64}$' -or
            (Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash.ToLowerInvariant() -cne $SourceSha256) {
            throw 'Pinned Gateway source archive digest mismatch.'
        }
        $source = Join-Path $root 'gateway'
        # ZIP extraction materializes committed symlink blobs as ordinary files,
        # matching Git for Windows without requiring a symlink privilege.
        [System.IO.Compression.ZipFile]::ExtractToDirectory($archive, $source)
        Assert-Owned $source $ExpectedSid
        foreach ($name in @('package.json', 'pnpm-lock.yaml', 'pnpm-workspace.yaml')) {
            if ((Get-FileHash -LiteralPath (Join-Path $source $name)).Hash -cne
                (Get-FileHash -LiteralPath (Join-Path $Gateway $name)).Hash) {
                throw 'Gateway frozen dependency inputs changed during extraction.'
            }
        }
        Set-Location -LiteralPath $source
        if ((& $Node -p 'process.arch') -cne 'arm64' -or (& $Node --version) -cne 'v24.24.0') {
            throw 'The pinned ARM64 Node is required.'
        }
        $corepack = Join-Path (Split-Path $Node) 'node_modules/corepack/dist/corepack.js'
        if (!(Test-Path -LiteralPath $corepack -PathType Leaf)) { throw 'Public Corepack entry is missing.' }
        $env:COREPACK_HOME = Join-Path $root 'corepack'
        $env:COREPACK_ENABLE_DOWNLOAD_PROMPT = '0'
        $env:PNPM_HOME = $bin
        & $Node $corepack enable --install-directory $bin
        & $Node $corepack pnpm install --frozen-lockfile
        Assert-Owned (Join-Path $source 'node_modules') $ExpectedSid
        if ($full -or $PublicCli -or $RegistryCapture) {
            # Use the complete package inventory so developer-only external
            # plugin copies cannot shadow the managed npm installation.
            $inventoryScript = @'
import { listBundledPluginPackArtifacts } from './scripts/lib/bundled-plugin-build-entries.mjs';
const ids = [...new Set(listBundledPluginPackArtifacts({ env: {} }).map((file) => file.split('/')[2]))].sort();
if (!ids.length || ids.some((id) => typeof id !== 'string' || !/^[a-z0-9][a-z0-9-]*$/.test(id))) {
  throw new Error('Expected a nonempty canonical bundled plugin inventory.');
}
process.stdout.write(ids.join(','));
'@
            $pluginIds = & $Node --input-type=module -e $inventoryScript
            if ($pluginIds -isnot [string] -or $pluginIds -cnotmatch '^[a-z0-9][a-z0-9-]*(,[a-z0-9][a-z0-9-]*)*$') {
                throw 'Invalid canonical bundled plugin inventory.'
            }
            $buildEnvironment = @{
                OPENCLAW_INTERNAL_DOCKER_BUILD = '1'
                OPENCLAW_INTERNAL_DOCKER_BUILD_PLUGIN_IDS = $pluginIds
                OPENCLAW_RUN_NODE_SKIP_DTS_BUILD = '1'
            }
            if ($PublicCli -or $RegistryCapture) { $buildEnvironment['GIT_COMMIT'] = $gatewayRevision }
            $savedBuildEnvironment = @{}
            foreach ($name in $buildEnvironment.Keys) {
                $savedBuildEnvironment[$name] = @{
                    Present = Test-Path -LiteralPath "Env:$name"
                    Value = [Environment]::GetEnvironmentVariable($name, 'Process')
                }
            }
            try {
                foreach ($name in $buildEnvironment.Keys) {
                    Set-Item -LiteralPath "Env:$name" -Value $buildEnvironment[$name]
                }
                Write-Output "Building distribution with $($pluginIds.Split(',').Count) canonical plugin directories."
                & $Node $corepack pnpm build:docker
            } finally {
                # Restore presence separately: PowerShell 7.5+ preserves an
                # empty variable when the .NET setter receives $null.
                foreach ($name in $buildEnvironment.Keys) {
                    $saved = $savedBuildEnvironment[$name]
                    if ($saved.Present) {
                        Set-Item -LiteralPath "Env:$name" -Value $saved.Value
                    } else {
                        Remove-Item -LiteralPath "Env:$name" -ErrorAction SilentlyContinue
                    }
                    if ((Test-Path -LiteralPath "Env:$name") -ne $saved.Present -or
                        ($saved.Present -and [Environment]::GetEnvironmentVariable($name, 'Process') -cne $saved.Value)) {
                        throw 'Distribution build environment restoration failed.'
                    }
                }
            }
            Assert-Owned (Join-Path $source 'dist') $ExpectedSid
        }
        if ($PublicCli) {
            foreach ($relative in @('openclaw.mjs', 'package.json', 'dist', 'dist/entry.js', 'dist/build-info.json', 'dist/plugin-sdk/sandbox.js')) {
                $artifact = Get-Item -LiteralPath (Join-Path $source $relative)
                if ($artifact.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                    throw 'The public CLI must use physical release artifacts.'
                }
                Assert-Owned $artifact.FullName $ExpectedSid
            }
            $env:OPENCLAW_LIVE_WINDOWS_RELEASE_CLI = '1'
            $env:OPENCLAW_TEST_RELEASE_CLI_PATH = Join-Path $source 'openclaw.mjs'
            $env:OPENCLAW_TEST_RELEASE_COMMIT = $gatewayRevision
        }
        if ($full) {
            . (Join-Path $PSScriptRoot 'check-windows-prebuilt-git.ps1')
            $GitProbeReceipt = Read-PrebuiltGitReceipt $Gateway $GitProbeReceiptSha256
            if ([string]::IsNullOrEmpty($GitProbeReceipt)) { throw 'The Full prebuilt fixture receipt must be supplied.' }
            $prebuilt = $GitProbeReceipt | ConvertFrom-Json
            if ($prebuilt.executableSha256 -cnotmatch '^[a-f0-9]{64}$') { throw 'Invalid Full prebuilt fixture digest.' }
            $env:OPENCLAW_E2E_MXC_GIT_PROBE = $GitProbeReceipt
        }
        if ($needsRust -and !$usesPrebuilt) { & $Rustc -vV }
        & $Git --version
        $report = Join-Path $root 'vitest.json'
        $log = Join-Path $root 'vitest.log'
        & $Node --import ./scripts/tsx.mjs scripts/test-live.mts --no-quiet -- `
            @testPaths `
            --reporter=verbose --reporter=json "--outputFile=$report" 2>&1 |
            Tee-Object -FilePath $log
        if ($LASTEXITCODE -ne 0) { throw "Windows live tests exited $LASTEXITCODE." }
        Assert-Owned $report $ExpectedSid
        Assert-Owned $log $ExpectedSid
        $result = Get-Content -Raw -LiteralPath $report | ConvertFrom-Json
        $cases = @($result.testResults | ForEach-Object { $_.assertionResults })
        if ($result.numTotalTests -ne $expected.Count -or $result.numPassedTests -ne $expected.Count -or
            $result.numPendingTests -ne 0 -or $result.numTodoTests -ne 0 -or
            $cases.Count -ne $expected.Count -or @($cases | Where-Object { $_.status -cne 'passed' }).Count -ne 0) {
            throw 'Every selected standard-user live test must pass without skips.'
        }
        foreach ($title in $expected) {
            if (@($cases | Where-Object { $_.title -ceq $title }).Count -ne 1) {
                throw "Missing or duplicate live assertion: $title"
            }
        }
        if ($RegistryCapture) {
            if (!$result.success -or $result.numFailedTests -ne 0 -or $result.testResults.Count -ne 1 -or
                $result.testResults[0].status -cne 'passed' -or
                !$result.testResults[0].name.Replace('\', '/').EndsWith('/' + $testPaths[0])) {
                throw 'The exact registry capture live case must pass.'
            }
            if ((Get-Item -LiteralPath $log).Length -gt 2MB) { throw 'Unexpectedly large registry test log.' }
            $markers = [regex]::Matches((Get-Content -Raw -LiteralPath $log), '(?m)^\[mxc-registry\] verified retired journals (\{[^\r\n]*\})\r?$')
            if ($markers.Count -ne 1) { throw 'Missing or duplicate retired journal receipt.' }
            $retired = $markers[0].Groups[1].Value | ConvertFrom-Json
            if (($retired.absent -isnot [int] -and $retired.absent -isnot [long]) -or $retired.absent -lt 1) {
                throw 'Registry retirement must remove a positively witnessed journal.'
            }
            @{
                sid = $ExpectedSid; suite = $suite; gateway = $gatewayRevision; guest = $usedGuest
                passed = 1; skipped = 0; registryCapture = $true; absentJournals = $retired.absent
            } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $root 'result.json')
            Write-Output 'Standard account passed managed registry activation and retirement with zero skips.'
            exit 0
        }
        if ($PublicCli) {
            if (!$result.success -or $result.numFailedTests -ne 0 -or $result.testResults.Count -ne 1 -or
                $result.testResults[0].status -cne 'passed' -or
                !$result.testResults[0].name.Replace('\', '/').EndsWith('/' + $testPaths[0])) {
                throw 'The exact public CLI live case must pass.'
            }
            if ((Get-Item -LiteralPath $log).Length -gt 2MB) { throw 'Unexpectedly large public CLI test log.' }
            $markers = [regex]::Matches((Get-Content -Raw -LiteralPath $log), '(?m)^windows-release-cli (\{[^\r\n]*\})\r?$')
            if ($markers.Count -ne 1) { throw 'Missing or duplicate public release CLI receipt.' }
            $release = $markers[0].Groups[1].Value | ConvertFrom-Json
            $package = Get-Content -Raw -LiteralPath (Join-Path $source 'package.json') | ConvertFrom-Json
            $files = @('openclaw.mjs', 'package.json', 'dist/entry.js', 'dist/build-info.json', 'dist/plugin-sdk/sandbox.js')
            if ($release.layout -cne 'built-source' -or $release.commit -cne $gatewayRevision -or $release.version -cne $package.version -or
                $release.node -cne 'v24.24.0' -or $release.platform -cne 'win32' -or $release.arch -cne 'arm64' -or
                $release.windowsBuild -lt 22000 -or $release.files.Count -ne $files.Count -or
                ($release.files -join '|') -cne ($files -join '|')) {
                throw 'The public release CLI artifact receipt is incomplete.'
            }
            @{
                sid = $ExpectedSid; suite = $suite; gateway = $gatewayRevision; guest = $usedGuest
                passed = 1; skipped = 0; publicReleaseCli = $true; release = $release
            } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $root 'result.json')
            Write-Output 'Standard account passed the public release CLI case with zero skips.'
            exit 0
        }
        # The upstream Git test also accepts a safe ownership refusal. This lane
        # additionally requires the positive same-owner branch and staged control.
        if ((Get-Item -LiteralPath $log).Length -gt 2MB) { throw 'Unexpectedly large test log.' }
        $text = Get-Content -Raw -LiteralPath $log
        if ($full) {
            $prebuiltRows = [regex]::Matches($text, '(?m)^\[mxc-git\] verified prebuilt fixture [^\r\n]*\r?$')
            $prebuiltLine = "[mxc-git] verified prebuilt fixture target=aarch64-pc-windows-msvc sha256=$($prebuilt.executableSha256)"
            if ($prebuiltRows.Count -ne 1 -or $prebuiltRows[0].Value.TrimEnd("`r") -cne $prebuiltLine) {
                throw 'The Full Git case did not prove its exact prebuilt fixture.'
            }
        }
        $required = @(
            'host-source current-user', 'host-gitdir current-user',
            'guest-source current-user', 'guest-gitdir current-user', 'original-head 0 expected',
            'original-commit 0 expected', 'original-index 0 expected', 'original-working 0 expected',
            'guest-git-home current-user',
            'guest-private-source current-user', 'guest-private-gitdir current-user',
            'private-init 0 expected', 'private-head 0 expected', 'private-add 0 expected',
            'private-index 0 expected', 'private-working-copy 0 expected'
        )
        if ($full) {
            $required += @(
                'guest-private-bare-source current-user', 'guest-private-bare-gitdir current-user',
                'private-bare-before 0 empty', 'private-bare-init 0 expected',
                'private-bare-kind 0 expected', 'private-bare-format 0 expected',
                'private-bare-head 0 expected', 'private-bare-ref-write 0 expected',
                'private-bare-ref-read 0 expected', 'private-before 0 empty',
                'private-kind 0 expected', 'private-format 0 expected'
            )
            # Observe the empty-template default independently; only the real
            # template-backed bare/worktree initialization can satisfy this lane.
            $defaults = [regex]::Matches($text, '(?<![a-z-])empty-init [-0-9]+ [a-z-]+(?![a-z-])')
            if ($defaults.Count -ne 1 -or $defaults[0].Value -cnotin @('empty-init 0 expected', 'empty-init 1 other')) {
                throw 'Missing or unexpected empty-template Git observation.'
            }
            if ($defaults[0].Value -ceq 'empty-init 1 other') {
                $required += @('empty-init-head-lock leading-directory', 'empty-init-reason not-reported')
            }
        }
        foreach ($row in $required) {
            if ([regex]::Matches($text, '(?<![a-z-])' + [regex]::Escape($row) + '(?![a-z-])').Count -ne 1) {
                throw "Missing or duplicate ownership evidence: $row"
            }
        }
        $receipt = @{
            sid = $ExpectedSid; suite = $suite; gateway = $gatewayRevision; guest = $usedGuest
            passed = $expected.Count; skipped = 0; sameOwner = $true; stagedControl = $true
        }
        if ($full) {
            $receipt['prebuiltGitSha256'] = $prebuilt.executableSha256
            foreach ($key in @('callerModel', 'allowed', 'denied', 'revoked', 'interrupted')) {
                $receipt[$key] = $true
            }
        }
        $receipt | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $root 'result.json')
        Write-Output "Standard account passed $suite with $($expected.Count) tests and zero skips."
        exit 0
    } catch {
        Write-Error $_ -ErrorAction Continue
        [Console]::Error.WriteLine('[windows-standard-user] FAILED (exit 1)')
        exit 1
    }
}

$account = $null
$process = $null
$stdoutTask = $null
$stderrTask = $null
$password = $null
$failure = $null
$cleanupFailure = $null
$prebuiltReceiptFile = $null
try {
    if ($env:GITHUB_ACTIONS -cne 'true' -or $env:GITHUB_REPOSITORY -cne 'openclaw/autoreview' -or
        $env:GITHUB_REF -cne 'refs/heads/main' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {
        throw 'This qualification requires the opted-in hosted main-branch workflow.'
    }
    $os = Get-CimInstance Win32_OperatingSystem
    $cpus = @(Get-CimInstance Win32_Processor | ForEach-Object { $_.Architecture })
    if ($os.ProductType -ne 1 -or [int]$os.BuildNumber -lt 22000 -or $cpus.Count -eq 0 -or
        @($cpus | Where-Object { $_ -ne 12 }).Count -ne 0) { throw 'Windows 11 ARM64 is required.' }
    $publicInputs = @($Node, $Git)
    if ($SdkPathProbe) { $publicInputs += Join-Path $SdkRoot 'package.json' } elseif ($needsRust) { $publicInputs += $Rustc }
    foreach ($file in $publicInputs) {
        if (!(Test-Path -LiteralPath $file -PathType Leaf)) { throw 'A public tool input is missing.' }
        if ($file.StartsWith($env:USERPROFILE + '\', [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Public tools must not reside in the runner profile.'
        }
    }
    if ((& $Git -C $Gateway rev-parse HEAD) -cne $gatewayRevision) { throw 'Gateway source pin mismatch.' }
    if (!$SdkPathProbe) {
        $sourceArchive = Join-Path $Gateway '.qualification/gateway-source.zip'
        $env:GIT_NO_LAZY_FETCH = '1'
        if ($PrebuiltProbe) {
            & $Git -C $Gateway archive --format=zip "--output=$sourceArchive" $gatewayRevision -- `
                test/fixtures/mxc-autoreview-git.rs test/fixtures/mxc-autoreview-owner.rs test/fixtures/mxc-autoreview-git-probe.mts
        } elseif ($CompileProbe) {
            & $Git -C $Gateway archive --format=zip "--output=$sourceArchive" $gatewayRevision -- `
                test/fixtures/mxc-autoreview-git.rs test/fixtures/mxc-autoreview-owner.rs
        } else {
            & $Git -C $Gateway archive --format=zip "--output=$sourceArchive" $gatewayRevision
        }
        $SourceSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $sourceArchive).Hash.ToLowerInvariant()
    }
    if ($usesPrebuilt) {
        . (Join-Path $PSScriptRoot 'check-windows-prebuilt-git.ps1')
        $GitProbeReceipt = New-PrebuiltGitProbe $sourceArchive $Gateway $Rustc
        $builtProbe = $GitProbeReceipt | ConvertFrom-Json
        $prebuiltReceiptFile = New-PrebuiltGitReceipt $Gateway $GitProbeReceipt
        $GitProbeReceiptSha256 = $prebuiltReceiptFile.Digest
        Write-Output ('[windows-prebuilt-builder] ' + (@{
            schema = 'windows-prebuilt-git-v1'; source = $gatewayRevision; sourceArchiveSha256 = $SourceSha256
            target = $builtProbe.target; edition = $builtProbe.edition
            gitSha256 = $builtProbe.gitSha256; ownerSha256 = $builtProbe.ownerSha256
            executableSha256 = $builtProbe.executableSha256
            compilerSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $Rustc).Hash.ToLowerInvariant()
        } | ConvertTo-Json -Compress))
    }
    $RunName = 'mxc-standard-' + [Guid]::NewGuid().ToString('N').Substring(0, 12)
    $name = 'mxc' + [Guid]::NewGuid().ToString('N').Substring(0, 12)
    # The password never leaves process memory and is never a command argument.
    $password = [System.Security.SecureString]::new()
    foreach ($character in ('Aa1!' + [Convert]::ToBase64String([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(48))).ToCharArray()) {
        $password.AppendChar($character)
    }
    $password.MakeReadOnly()
    $account = New-LocalUser -Name $name -Password $password -AccountExpires (Get-Date).AddHours(1) `
        -Description 'Disposable MXC standard-user qualification'
    $sid = $account.SID.Value
    $users = Get-LocalGroup -SID 'S-1-5-32-545'
    if (@(Get-LocalGroupMember -Group $users | Where-Object { $_.SID.Value -ceq $sid }).Count -eq 0) {
        Add-LocalGroupMember -Group $users -Member $account
    }
    $groups = @(Get-LocalGroup | Where-Object {
        @(Get-LocalGroupMember -Group $_ | Where-Object { $_.SID.Value -ceq $sid }).Count -gt 0
    })
    if ($groups.Count -ne 1 -or $groups[0].SID.Value -cne 'S-1-5-32-545') {
        throw 'The ephemeral account must belong only to local Users.'
    }

    $start = [System.Diagnostics.ProcessStartInfo]::new()
    $start.FileName = Join-Path $PSHOME 'pwsh.exe'
    $start.WorkingDirectory = $Gateway
    $start.UserName = $name
    $start.Domain = $env:COMPUTERNAME
    $start.Password = $password
    $start.UseShellExecute = $false
    $start.LoadUserProfile = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    # Do not access Environment: a null environment makes CreateProcessWithLogonW
    # construct the target user's environment instead of inheriting runner secrets.
    foreach ($argument in @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $PSCommandPath,
        '-Child', '-ExpectedSid', $sid, '-RunName', $RunName,
        '-Gateway', $Gateway, '-Node', $Node, '-Git', $Git)) {
        $start.ArgumentList.Add($argument)
    }
    if ($SdkPathProbe) {
        foreach ($argument in @('-SdkPathProbe', '-SdkRoot', $SdkRoot)) { $start.ArgumentList.Add($argument) }
    } else {
        foreach ($argument in @('-SourceSha256', $SourceSha256)) { $start.ArgumentList.Add($argument) }
        if ($needsRust) {
            foreach ($argument in @('-Rustc', $Rustc)) { $start.ArgumentList.Add($argument) }
        }
    }
    if ($usesPrebuilt) {
        foreach ($argument in @('-GitProbeReceiptSha256', $GitProbeReceiptSha256)) { $start.ArgumentList.Add($argument) }
    }
    if ($PrebuiltProbe) {
        $start.ArgumentList.Add('-PrebuiltProbe')
    } elseif ($CompileProbe) {
        $start.ArgumentList.Add('-CompileProbe')
    } elseif ($PublicCli) {
        $start.ArgumentList.Add('-PublicCli')
    } elseif ($RegistryCapture) {
        $start.ArgumentList.Add('-RegistryCapture')
    } elseif ($GitOnly) {
        $start.ArgumentList.Add('-GitOnly')
    } elseif ($full) {
        $start.ArgumentList.Add('-Skill')
        $start.ArgumentList.Add($Skill)
    }
    if ($usesPrebuilt) {
        $commandLineChars = Get-LogonCommandLineLength $start
        Write-Output ('[windows-standard-user-launch] ' + (@{
            schema = 'windows-standard-user-launch-v1'; commandLineChars = $commandLineChars; limit = 1024
        } | ConvertTo-Json -Compress))
        if ($commandLineChars -gt 1024) { throw 'The account command line exceeds the native logon limit.' }
    }
    $operationLimit = if ($SdkPathProbe) { 180000 } else { 1500000 }
    $operationClock = [System.Diagnostics.Stopwatch]::StartNew()
    if ($full -or $CompileProbe -or $PrebuiltProbe) { Test-AccountProcessSettlement $start $sid $operationClock $operationLimit }
    if ($operationClock.ElapsedMilliseconds -ge $operationLimit) { throw 'The account operation budget is exhausted.' }
    $process = [System.Diagnostics.Process]::Start($start)
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    $remainingOperation = [Math]::Max(0, $operationLimit - $operationClock.ElapsedMilliseconds)
    if (!$process.WaitForExit([int]$remainingOperation)) {
        if ($SdkPathProbe) { throw 'SDK path diagnostic exceeded three minutes.' }
        throw 'Standard-user qualification exceeded twenty-five minutes.'
    }
    if ($process.ExitCode -ne 0) { throw "Standard-user qualification exited $($process.ExitCode)." }
    $compileWitnesses = $null
    if ($CompileProbe) {
        . (Join-Path $PSScriptRoot 'check-windows-compile-processes.ps1')
        try {
            $profiles = @(Get-CimInstance Win32_UserProfile -Filter "SID='$sid'")
            if ($profiles.Count -ne 1) { throw 'Missing compile profile.' }
            $compileProfile = $profiles[0].LocalPath
            $witnessPath = Join-Path (Join-Path $compileProfile $RunName) 'compile-identities.json'
            $compileWitnesses = Read-CompileWitnesses $witnessPath $sid $SourceSha256
        } catch { throw 'The compile-only parent could not verify its private witness record.' }
    }
    try {
        Join-AccountProcesses $sid $operationClock $operationLimit
    } catch {
        $settlementFailure = $_
        if ($CompileProbe) {
            try {
                # Reopen and revalidate every survivor under the original account
                # budget. The private map supplies only earlier opaque ordinals.
                Write-CompileCensus $sid 'final-survivors' $compileWitnesses.Started $compileWitnesses.Known `
                    $compileProfile $Rustc $null $operationClock $operationLimit
            } catch {
                Write-Output '[windows-compile-processes] {"schema":"windows-compile-processes-v1","stage":"final-survivors","outcome":"identity-unverified","count":null}'
            }
        }
        throw $settlementFailure
    }
    $targetProfile = @(Get-CimInstance Win32_UserProfile -Filter "SID='$sid'")
    if ($targetProfile.Count -ne 1) { throw 'The exact test profile is unavailable.' }
    $receiptPath = Join-Path (Join-Path $targetProfile[0].LocalPath $RunName) 'result.json'
    Assert-Owned $receiptPath $sid
    $receipt = Get-Content -Raw -LiteralPath $receiptPath | ConvertFrom-Json
    if ($receipt.sid -cne $sid -or $receipt.suite -cne $suite -or $receipt.gateway -cne $gatewayRevision -or
        $receipt.guest -cne $usedGuest -or $receipt.passed -ne $expected.Count -or $receipt.skipped -ne 0) {
        throw 'The standard-user result receipt is incomplete.'
    }
    if ($PrebuiltProbe -and ($receipt.prebuilt -cne $true -or $receipt.hostOwner -cne $true -or
        $receipt.executableSha256 -cne ($GitProbeReceipt | ConvertFrom-Json).executableSha256)) {
        throw 'The prebuilt fixture control receipt is incomplete.'
    }
    if ($full -and $receipt.prebuiltGitSha256 -cne ($GitProbeReceipt | ConvertFrom-Json).executableSha256) {
        throw 'The Full prebuilt fixture receipt is incomplete.'
    }
    if ($CompileProbe -and ($receipt.compiled -cne $true -or $receipt.hostOwner -cne $true)) {
        throw 'The compile-only control receipt is incomplete.'
    }
    if ($SdkPathProbe -and ($receipt.probe.schema -cne 'mxc-sdk-path-v2' -or
        $receipt.probe.compactDisposition -cne 'compact-layout-ready')) {
        throw 'The SDK path diagnostic receipt is incomplete.'
    }
    if ($PublicCli -and ($receipt.publicReleaseCli -cne $true -or $receipt.release.commit -cne $gatewayRevision)) {
        throw 'The public release CLI receipt is incomplete.'
    }
    if ($RegistryCapture -and ($receipt.registryCapture -cne $true -or
        ($receipt.absentJournals -isnot [int] -and $receipt.absentJournals -isnot [long]) -or $receipt.absentJournals -lt 1)) {
        throw 'The managed registry retirement receipt is incomplete.'
    }
} catch {
    $failure = $_
} finally {
    try {
        if ($account) {
            $sid = $account.SID.Value
            if ((Get-LocalUser -Name $account.Name).SID.Value -cne $sid) { throw 'Ephemeral account SID changed.' }
            $launcherTreeTermination = $false
            if ($process -and !$process.HasExited) {
                if (!$failure) { $failure = 'The launcher remained live after apparent completion.' }
                $process.Kill($true)
                $launcherTreeTermination = $true
                $process.WaitForExit(10000) | Out-Null
            }
            # Parent exit does not prove descendant settlement. This fresh SID is
            # exclusive to this job; inspect and settle its remaining processes.
            $cleanupProcesses = @(Get-AccountProcesses $sid)
            $terminationRequests = 0
            if (!$failure -and $cleanupProcesses.Count -ne 0) {
                $failure = 'New standard-user processes appeared after the settlement gate.'
            }
            foreach ($remaining in $cleanupProcesses) {
                $held = $null
                try {
                    try {
                        $held = [System.Diagnostics.Process]::GetProcessById($remaining.ProcessId)
                        $null = $held.Handle
                    } catch {
                        $current = Get-CimInstance Win32_Process -Filter "ProcessId=$($remaining.ProcessId)"
                        if (!$current -or $current.CreationDate -ne $remaining.CreationDate) { continue }
                        throw
                    }
                    $current = Get-CimInstance Win32_Process -Filter "ProcessId=$($remaining.ProcessId)"
                    if ($held.HasExited -or !$current -or $current.CreationDate -ne $remaining.CreationDate) { continue }
                    try {
                        $owner = Invoke-CimMethod -InputObject $current -MethodName GetOwnerSid
                    } catch {
                        if ($held.HasExited) { continue }
                        throw
                    }
                    if ($held.HasExited) { continue }
                    if ($owner.ReturnValue -ne 0 -or $owner.Sid -cne $sid) {
                        throw 'A remaining process no longer has the verified test identity.'
                    }
                    # Kill reuses this held handle, so PID reuse cannot redirect
                    # termination to an unrelated successor after the SID check.
                    $held.Kill()
                    $terminationRequests++
                } finally {
                    if ($held) { $held.Dispose() }
                }
            }
            $deadline = (Get-Date).AddSeconds(20)
            do {
                $remaining = @(Get-AccountProcesses $sid)
                $targetProfiles = @(Get-CimInstance Win32_UserProfile -Filter "SID='$sid'")
                if ($remaining.Count -eq 0 -and @($targetProfiles | Where-Object { $_.Loaded }).Count -eq 0) { break }
                Start-Sleep -Milliseconds 500
            } while ((Get-Date) -lt $deadline)
            if ($remaining.Count -ne 0 -or @($targetProfiles | Where-Object { $_.Loaded }).Count -ne 0) {
                throw 'The exact test SID still has processes or a loaded profile; cleanup refused.'
            }
            foreach ($targetProfile in $targetProfiles) {
                if ($targetProfile.Special -or $targetProfile.SID -cne $sid) { throw 'Unexpected profile identity.' }
                $targetProfilePath = $targetProfile.LocalPath
                $targetProfile | Remove-CimInstance
                if (Test-Path -LiteralPath $targetProfilePath) { throw 'Native profile removal left files behind.' }
            }
            Remove-LocalUser -SID $account.SID
            if (@(Get-LocalUser | Where-Object { $_.SID.Value -ceq $sid }).Count -ne 0 -or
                @(Get-CimInstance Win32_UserProfile -Filter "SID='$sid'").Count -ne 0) {
                throw 'The exact test account/profile remains after native cleanup.'
            }
            $cleanupReceipt = @{
                schema = 'windows-standard-user-cleanup-v1'; observed = $cleanupProcesses.Count
                terminationRequests = $terminationRequests; notRequested = $cleanupProcesses.Count - $terminationRequests
                launcherTreeTermination = $launcherTreeTermination
                remaining = 0; profileLoaded = $false
            } | ConvertTo-Json -Compress
            Write-Output "[windows-standard-user-cleanup] $cleanupReceipt"
            Write-Output 'Removed the exact ephemeral account and unloaded profile; no matching identity remains.'
        }
    } catch { $cleanupFailure = $_ }
    foreach ($capture in @($stdoutTask, $stderrTask)) {
        if (!$capture) { continue }
        try {
            if (!$capture.Wait(5000)) { throw 'A child output pipe remained open after settlement.' }
            $output = $capture.GetAwaiter().GetResult()
            if ($output.Length -gt 2MB) { throw 'Unexpectedly large child output.' }
            Write-Output $output
        } catch { $cleanupFailure = $_ }
    }
    if ($process) { $process.Dispose() }
    if ($password) { $password.Dispose() }
    if ($prebuiltReceiptFile) { $prebuiltReceiptFile.Handle.Dispose() }
}
if ($failure -or $cleanupFailure) {
    if ($failure) { Write-Error $failure -ErrorAction Continue }
    if ($cleanupFailure) { Write-Error "Standard-user cleanup failed: $cleanupFailure" -ErrorAction Continue }
    [Console]::Error.WriteLine('[windows-standard-user] FAILED (exit 1)')
    exit 1
}
$summary = if ($PrebuiltProbe) {
    'Passed the verified prebuilt Rust Git fixture in the standard account; both ownership roots and zero survivors verified, exact account/profile removed. No child compilation, Gateway or guest flow was exercised.'
} elseif ($CompileProbe) {
    'Passed the exact Windows Rust Git fixture compile and host ownership control; zero surviving processes and exact account/profile removal. No Gateway or guest flow was exercised.'
} elseif ($SdkPathProbe) {
    'Completed Windows SDK path diagnostic; exact account and unloaded profile removed. This control does not qualify the full guest flow.'
} elseif ($GitOnly) {
    'Passed Windows 11 ARM64 standard-user Git diagnostic: 1 test, zero skips; same-owner original snapshot and private staged control; exact account and unloaded profile removed.'
} elseif ($PublicCli) {
    'Passed Windows 11 ARM64 standard-user compiled-source CLI: 1 test, zero skips; attached Ctrl+C and slow disposal; exact account and unloaded profile removed. Installed-package lifecycle remains separate.'
} elseif ($RegistryCapture) {
    'Passed Windows 11 ARM64 standard-user managed registry: 1 test, zero skips; physical capture, factory deregistration, zero model calls and witnessed journal retirement; exact account and unloaded profile removed. Full guest qualification remains separate.'
} else {
    'Passed Windows 11 ARM64 standard-user MXC: 2 tests, zero skips; same-owner Git and staged finding; caller model, denied/revoked/interrupted paths; exact account and unloaded profile removed.'
}
$summary |
    Tee-Object -FilePath $env:GITHUB_STEP_SUMMARY -Append
