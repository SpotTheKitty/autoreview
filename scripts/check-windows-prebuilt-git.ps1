# Build the synthetic test fixture before creating the product account. The
# archive is also the child's source input, so checkout newline filters cannot
# create a different source identity on either side of this boundary.
function New-PrebuiltGitReceipt([string]$Gateway, [string]$Receipt) {
    $path = Join-Path $Gateway '.qualification/prebuilt-git/receipt.json'
    $bytes = [Text.UTF8Encoding]::new($false, $true).GetBytes($Receipt)
    if ($bytes.Length -lt 1 -or $bytes.Length -gt 4KB) { throw 'Invalid prebuilt receipt size.' }
    $file = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $file.Write($bytes) } finally { $file.Dispose() }
    # Hold the created receipt read-only through account settlement. The child
    # receives its digest, avoiding CreateProcessWithLogonW's 1024-character limit.
    $held = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        $digest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($held)).ToLowerInvariant()
        if ($digest -cne [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()) {
            throw 'The created prebuilt receipt changed.'
        }
        return @{ Handle = $held; Digest = $digest }
    } catch { $held.Dispose(); throw }
}

function Read-PrebuiltGitReceipt([string]$Gateway, [string]$Digest) {
    if ($Digest -cnotmatch '^[a-f0-9]{64}$') { throw 'Invalid prebuilt receipt digest.' }
    $path = Join-Path $Gateway '.qualification/prebuilt-git/receipt.json'
    $item = Get-Item -LiteralPath $path
    if ($item -isnot [IO.FileInfo]) { throw 'The prebuilt receipt must be a regular file.' }
    $ancestor = $item
    while ($null -ne $ancestor) {
        if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'The prebuilt receipt must have physical ancestry.' }
        $ancestor = if ($ancestor -is [IO.DirectoryInfo]) { $ancestor.Parent } else { $ancestor.Directory }
    }
    $file = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        if ($file.Length -lt 1 -or $file.Length -gt 4KB) { throw 'Invalid prebuilt receipt size.' }
        $bytes = [byte[]]::new([int]$file.Length)
        $file.ReadExactly($bytes)
        if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant() -cne $Digest) {
            throw 'The prebuilt receipt digest does not match its builder.'
        }
        return [Text.UTF8Encoding]::new($false, $true).GetString($bytes)
    } finally { $file.Dispose() }
}

function Get-LogonCommandLineLength([Diagnostics.ProcessStartInfo]$Start) {
    if ($Start.Arguments.Length -ne 0) { throw 'The account launcher requires structured arguments.' }
    # Match .NET's Windows BuildCommandLine/PasteArguments serialization without
    # exposing arguments or accessing Environment (which must remain null).
    $name = $Start.FileName.Trim()
    $length = $name.Length + 1 # terminating NUL
    if (!$name.StartsWith('"') -or !$name.EndsWith('"')) { $length += 2 }
    foreach ($argument in $Start.ArgumentList) {
        $length += 1 + $argument.Length
        if ($argument.Length -eq 0 -or $argument -match '[\s"]') {
            $length += 2
            foreach ($quote in [regex]::Matches($argument, '\\*"')) { $length += $quote.Length }
            $length += [regex]::Match($argument, '\\+$').Length
        }
    }
    return $length
}

function New-PrebuiltGitProbe([string]$Archive, [string]$Gateway, [string]$Rustc) {
    $root = Join-Path $Gateway '.qualification/prebuilt-git'
    New-Item -ItemType Directory -Path $root | Out-Null
    $zip = [IO.Compression.ZipFile]::OpenRead($Archive)
    try {
        foreach ($name in @('mxc-autoreview-git.rs', 'mxc-autoreview-owner.rs')) {
            $entry = $zip.GetEntry("test/fixtures/$name")
            if (!$entry -or $entry.Length -gt 128KB) { throw 'Missing or oversized pinned Rust fixture source.' }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, (Join-Path $root $name), $false)
        }
    } finally { $zip.Dispose() }
    $helper = Join-Path $root 'git-capture-probe.exe'
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $Rustc
    $start.WorkingDirectory = $root
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($argument in @('--edition=2021', '--target', 'aarch64-pc-windows-msvc',
        (Join-Path $root 'mxc-autoreview-git.rs'), '-o', $helper)) { $start.ArgumentList.Add($argument) }
    $compiler = $null
    try {
        $compiler = [Diagnostics.Process]::Start($start)
        $null = $compiler.Handle
        $stdout = $compiler.StandardOutput.ReadToEndAsync()
        $stderr = $compiler.StandardError.ReadToEndAsync()
        if (!$compiler.WaitForExit(120000)) { throw 'The hosted fixture compiler exceeded its case bound.' }
        foreach ($capture in @($stdout, $stderr)) {
            if (!$capture.Wait(1000) -or $capture.GetAwaiter().GetResult().Length -gt 32KB) {
                throw 'The hosted fixture compiler output did not settle.'
            }
        }
        if ($compiler.ExitCode -ne 0) { throw 'The hosted fixture compiler failed.' }
    } finally {
        if ($compiler) {
            if (!$compiler.HasExited) {
                $compiler.Kill()
                if (!$compiler.WaitForExit(1000)) { throw 'The exact failed fixture compiler did not settle.' }
            }
            $compiler.Dispose()
        }
    }
    $file = Get-Item -LiteralPath $helper
    if ($file -isnot [IO.FileInfo] -or $file.Length -gt 128MB -or
        ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Invalid compiled fixture file.' }
    # This structural machine check precedes the shared child's stronger PE and
    # source checks. No signature service or image census runs in that account.
    $bytes = [IO.File]::ReadAllBytes($helper)
    if ($bytes.Length -lt 64 -or [BitConverter]::ToUInt16($bytes, 0) -ne 0x5a4d) {
        throw 'The compiled fixture is not a PE image.'
    }
    $offset = [BitConverter]::ToUInt32($bytes, 60)
    if ($offset -lt 64 -or $offset -gt $bytes.Length - 26 -or
        [BitConverter]::ToUInt32($bytes, $offset) -ne 0x4550 -or
        [BitConverter]::ToUInt16($bytes, $offset + 4) -ne 0xaa64 -or
        [BitConverter]::ToUInt16($bytes, $offset + 24) -ne 0x20b) {
        throw 'The compiled fixture is not the expected ARM64 PE32+ image.'
    }
    return (@{
        path = $helper; target = 'aarch64-pc-windows-msvc'; edition = '2021'
        gitSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $root 'mxc-autoreview-git.rs')).Hash.ToLowerInvariant()
        ownerSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $root 'mxc-autoreview-owner.rs')).Hash.ToLowerInvariant()
        executableSha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
    } | ConvertTo-Json -Compress)
}

function Invoke-PrebuiltGitProbe([string]$Gateway, [string]$Root, [string]$Sid, [string]$Node,
    [string]$SourceSha256, [string]$GitProbeReceipt) {
    $archive = Join-Path $Gateway '.qualification/gateway-source.zip'
    if ($SourceSha256 -cnotmatch '^[a-f0-9]{64}$' -or
        (Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash.ToLowerInvariant() -cne $SourceSha256) {
        throw 'Pinned prebuilt fixture source archive digest mismatch.'
    }
    $source = Join-Path $Root 'prebuilt-source'
    [IO.Compression.ZipFile]::ExtractToDirectory($archive, $source)
    $files = @('mxc-autoreview-git.rs', 'mxc-autoreview-owner.rs', 'mxc-autoreview-git-probe.mts')
    if (@(Get-ChildItem -LiteralPath $source -File -Recurse).Count -ne $files.Count) {
        throw 'Unexpected prebuilt fixture source inventory.'
    }
    foreach ($name in $files) { Assert-Owned (Join-Path $source "test/fixtures/$name") $Sid }
    $workspace = Join-Path $Root 'prebuilt-workspace'
    New-Item -ItemType Directory -Path $workspace | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $workspace '.git') | Out-Null
    Assert-Owned $source $Sid
    Assert-Owned $workspace $Sid
    Assert-Owned (Join-Path $workspace '.git') $Sid
    if ([string]::IsNullOrEmpty($GitProbeReceipt)) { throw 'The prebuilt fixture receipt must be supplied.' }
    $env:OPENCLAW_E2E_MXC_GIT_PROBE = $GitProbeReceipt
    $script = @'
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { pathToFileURL } from 'node:url';
assert.equal(process.platform, 'win32');
assert.equal(process.arch, 'arm64');
assert.equal(process.version, 'v24.24.0');
const { prepareMxcGitProbe } = await import(pathToFileURL(process.argv[1]).href);
const workspace = process.argv[2];
const helper = await prepareMxcGitProbe(workspace);
const result = await promisify(execFile)(helper, ['--host-owner'], { cwd: workspace, maxBuffer: 1024, timeout: 10000 });
assert.equal(result.stderr, '');
assert.equal(result.stdout.trim().split(/\r?\n/u).join('|'), 'host-source current-user|host-gitdir current-user');
console.info('[mxc-git] verified prebuilt host ownership');
'@
    $output = @(& $Node --input-type=module -e $script (Join-Path $source 'test/fixtures/mxc-autoreview-git-probe.mts') $workspace)
    if ($LASTEXITCODE -ne 0) { throw 'The shared prebuilt fixture control failed.' }
    $receipt = $GitProbeReceipt | ConvertFrom-Json
    $expected = "[mxc-git] verified prebuilt fixture target=aarch64-pc-windows-msvc sha256=$($receipt.executableSha256)"
    if ($output.Count -ne 2 -or $output[0] -cne $expected -or
        $output[1] -cne '[mxc-git] verified prebuilt host ownership') {
        throw 'The shared prebuilt fixture did not return its exact positive proof.'
    }
    Assert-Owned (Join-Path $workspace 'git-capture-probe.exe') $Sid
    $output | Write-Output
}
