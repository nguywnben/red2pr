[CmdletBinding()]
param(
    [ValidateSet('local', 'server', 'worker')]
    [string]$Mode = 'local',
    # Windows checkpoint directory ONLY (ADR-058): the WSL Linux data dir
    # is decoupled (-WslDataDir, default: install.sh's own Linux default).
    # $DataDir\install-state.json is the reboot checkpoint; it is never
    # passed to WSL as the Linux data directory.
    [string]$DataDir = "$env:ProgramData\Red2PR",
    [string]$WslDataDir = '',
    [string]$Manifest = "$PSScriptRoot\release-manifest.json",
    [string]$Signature = "$PSScriptRoot\release-manifest.sig",
    [switch]$DryRun,
    [switch]$VerifyOnly,
    [switch]$Resume,
    [ValidateSet('ed25519', 'cosign')]
    [string]$VerifyMode = 'ed25519',
    [string]$CosignBundle = '',
    [switch]$Upgrade,
    [switch]$Rollback,
    [switch]$Uninstall,
    [switch]$Purge,
    [switch]$ConfirmPurge
)

# Hardcoded Cosign identity pin (Security Auditor): only this repository's
# tagged release workflow may sign manifests. The tail anchor accepts only
# an exact v<semver> tag with an optional -prerelease suffix (PAND-26).
$CosignIdentityRegexp = '^https://github\.com/nguywnben/red2pr/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$'

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$installScript = Join-Path $PSScriptRoot 'install.sh'
$flatSecurityScript = Join-Path $PSScriptRoot 'sign_release.py'
$securityScript = if (Test-Path -LiteralPath $flatSecurityScript -PathType Leaf) { $flatSecurityScript } else { Join-Path (Split-Path $PSScriptRoot -Parent) 'security/sign_release.py' }
$trustRoot = Join-Path $PSScriptRoot 'trust-root.pub'
$revokedKeys = Join-Path $PSScriptRoot 'trust-root.revoked'

function Stop-Install([string]$Message, [int]$Code = 2) {
    [Console]::Error.WriteLine("red2pr installer: $Message")
    exit $Code
}

function ConvertTo-WslPath([string]$Path) {
    $resolved = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).Path
    $converted = & wsl.exe --exec wslpath --unix $resolved 2>$null
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace(($converted -join ''))) {
        Stop-Install "cannot map a verified local path into WSL: $Path"
    }
    return ($converted -join '').Trim()
}

function Get-ManifestField($Document, [string]$Name) {
    # Set-StrictMode-safe property access: a manifest missing the field
    # yields $null (fail-closed downstream) instead of a strict-mode throw.
    $property = $Document.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

function Test-WindowsPrecheck {
    # Windows-native verification that needs no WSL and no filesystem
    # mutation (ADR-058): Ed25519 key pin + revocation for ed25519 mode.
    # Runs BEFORE any needs_restart checkpoint is written, so an
    # unverified manifest can never create installer state.
    if ($VerifyMode -eq 'cosign') { return }
    $expectedKey = (Get-FileHash -LiteralPath $trustRoot -Algorithm SHA256).Hash.ToLowerInvariant()
    $manifestKey = Get-ManifestField $script:releaseDocument 'key_id'
    if (-not $manifestKey -or ([string]$manifestKey) -cne $expectedKey) {
        Stop-Install 'manifest key identifier does not match the pinned offline trust root'
    }
    if (Test-Path -LiteralPath $revokedKeys -PathType Leaf) {
        foreach ($revokedLine in (Get-Content -LiteralPath $revokedKeys)) {
            $trimmed = ([string]$revokedLine).Trim()
            if (-not $trimmed -or $trimmed.StartsWith('#')) { continue }
            if (($trimmed -split '\s+')[0] -ceq $expectedKey) { Stop-Install 'release signing key is revoked' }
        }
    }
}

function Get-WslUnavailableReason {
    # Returns '' when a WSL2 distribution is usable, else a human reason.
    # Pure probe: no checkpoint writes (callers decide mutation policy;
    # -VerifyOnly must never mutate, see ADR-058).
    $wslCommand = Get-Command wsl.exe -ErrorAction SilentlyContinue
    if (-not $wslCommand) { return 'WSL2 is not installed or not on PATH' }
    $statusOutput = & wsl.exe --status 2>&1
    if ($LASTEXITCODE -ne 0) { return 'WSL2 is unavailable' }
    $distributions = & wsl.exe --list --quiet 2>$null | ForEach-Object { ([string]$_).Trim([char]0, ' ', "`r", "`n") } | Where-Object { $_ }
    if (-not $distributions) { return 'no WSL2 distribution is installed' }
    $distributionDetails = & wsl.exe --list --verbose 2>$null | Out-String
    if ($LASTEXITCODE -ne 0 -or $distributionDetails -notmatch '(?m)\s2\s*$') {
        return 'no WSL2 (version 2) distribution is configured'
    }
    return ''
}

function Save-Checkpoint([string]$Phase, [string]$ManifestDigest) {
    if ($DryRun) { return }
    try {
        $canonicalDataDir = [System.IO.Path]::GetFullPath($DataDir)
        $programDataPath = [System.IO.Path]::GetFullPath($env:ProgramData).TrimEnd('\')
        $windowsPath = [System.IO.Path]::GetFullPath($env:windir).TrimEnd('\')
        $programFilesPath = [System.IO.Path]::GetFullPath($env:ProgramFiles).TrimEnd('\')
        if (
            $canonicalDataDir.TrimEnd('\') -ieq $programDataPath -or
            $canonicalDataDir.TrimEnd('\') -ieq $windowsPath -or
            $canonicalDataDir.StartsWith("$windowsPath\", [StringComparison]::OrdinalIgnoreCase) -or
            $canonicalDataDir.TrimEnd('\') -ieq $programFilesPath -or
            $canonicalDataDir.StartsWith("$programFilesPath\", [StringComparison]::OrdinalIgnoreCase) -or
            $canonicalDataDir.TrimEnd('\') -ieq [System.IO.Path]::GetPathRoot($canonicalDataDir).TrimEnd('\')
        ) {
            Stop-Install 'data directory resolves to a protected Windows system directory'
        }
        [System.IO.Directory]::CreateDirectory($canonicalDataDir) | Out-Null
        $checkpoint = [ordered]@{
            schema_version = 1
            phase = $Phase
            mode = $Mode
            data_dir = $canonicalDataDir
            manifest_sha256 = $ManifestDigest
            recorded_at_utc = [DateTime]::UtcNow.ToString('o')
        }
        $target = Join-Path $canonicalDataDir 'install-state.json'
        if (Test-Path -LiteralPath $target) {
            $existing = Get-Content -LiteralPath $target -Raw | ConvertFrom-Json
            if (
                $existing.phase -ceq $Phase -and
                $existing.mode -ceq $Mode -and
                $existing.data_dir -ceq $canonicalDataDir -and
                $existing.manifest_sha256 -ceq $ManifestDigest
            ) { return }
            Stop-Install 'an unrelated installer checkpoint already exists; inspect it before retrying'
        }
        $temporary = "$target.$([guid]::NewGuid().ToString('N')).tmp"
        [System.IO.File]::WriteAllText($temporary, ($checkpoint | ConvertTo-Json -Compress), [System.Text.UTF8Encoding]::new($false))
        Move-Item -LiteralPath $temporary -Destination $target
    }
    catch {
        Stop-Install "could not persist the non-secret reboot checkpoint: $($_.Exception.Message)"
    }
}

# Operation discipline mirrors install.sh (PAND-24): one operation, purge
# requires --uninstall --purge --confirm-purge, and verify modes never fall
# back into each other.
$operationCount = @($Upgrade, $Rollback, $Uninstall | Where-Object { $_ }).Count
if ($operationCount -gt 1) { Stop-Install 'only one of -Upgrade, -Rollback, -Uninstall may be given' }
if ($Purge -and -not $Uninstall) { Stop-Install '-Purge is only valid together with -Uninstall' }
if ($ConfirmPurge -and -not $Purge) { Stop-Install '-ConfirmPurge requires -Purge' }
if ($Purge -and -not $ConfirmPurge) { Stop-Install '-Purge requires -ConfirmPurge; refusing to delete data without explicit confirmation' }
if ($VerifyMode -eq 'ed25519' -and $CosignBundle) { Stop-Install '-CosignBundle requires -VerifyMode cosign (no silent mode fallback)' }
if ($VerifyMode -eq 'cosign' -and -not $CosignBundle) { Stop-Install '-VerifyMode cosign requires -CosignBundle' }
if ($WslDataDir -and ($WslDataDir -notmatch '^/[A-Za-z0-9._/-]+$' -or $WslDataDir -match '(^|/)\.\.(/|$)')) {
    Stop-Install '-WslDataDir must be a clean absolute Linux path (ADR-058 split from the Windows checkpoint dir)'
}
if (-not (Test-Path -LiteralPath $Manifest -PathType Leaf)) {
    Stop-Install 'signed release manifest is required'
}
if ($VerifyMode -ne 'cosign' -and -not (Test-Path -LiteralPath $Signature -PathType Leaf)) {
    Stop-Install 'signed release manifest and detached signature are required'
}
if ($VerifyMode -eq 'cosign' -and -not (Test-Path -LiteralPath $CosignBundle -PathType Leaf)) {
    Stop-Install 'Cosign bundle is required for -VerifyMode cosign'
}
if ($VerifyMode -ne 'cosign' -and -not (Test-Path -LiteralPath $trustRoot -PathType Leaf)) {
    Stop-Install 'pinned offline trust root is missing'
}

$script:releaseDocument = Get-Content -LiteralPath $Manifest -Raw | ConvertFrom-Json

# ADR-058 ordering: the ed25519 Windows-native precheck runs before ANY
# checkpoint write (in cosign mode a checkpoint may precede the full WSL
# verify, but -Resume re-verifies cryptographically and binds the manifest
# SHA-256 before proceeding). -VerifyOnly performs ZERO filesystem
# mutation (no checkpoint, no data directory) in all modes and fails
# closed when WSL2 — required for the full cryptographic verify — is
# unavailable.
Test-WindowsPrecheck
$wslUnavailableReason = Get-WslUnavailableReason
if ($wslUnavailableReason) {
    if ($VerifyOnly) {
        Stop-Install "needs_restart: cannot verify without WSL2 ($wslUnavailableReason); install or enable WSL2, reboot if requested, then rerun. No files were changed (-VerifyOnly)."
    }
    $manifestHash = (Get-FileHash -LiteralPath $Manifest -Algorithm SHA256).Hash.ToLowerInvariant()
    Save-Checkpoint 'needs_restart' $manifestHash
    Stop-Install "needs_restart: $wslUnavailableReason; follow the operator instructions, reboot if requested, then rerun with -Resume" 3
}

function Verify-Release {
    $manifestHash = (Get-FileHash -LiteralPath $Manifest -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($VerifyMode -eq 'cosign') {
        $manifestWsl = ConvertTo-WslPath $Manifest
        $bundleWsl = ConvertTo-WslPath $CosignBundle
        $securityWsl = ConvertTo-WslPath $securityScript
        # Version precheck (D5(i-A), PAND-147): cosign <3.1.5 rejects
        # published keyless bundles with an opaque error; fail here
        # naming the found and required versions (mirrors install.sh).
        # Runs in WSL because the cosign used below is the distribution's.
        $cosignVersionOutput = & wsl.exe --exec cosign version 2>&1 | Out-String
        $cosignVersion = ''
        if ($cosignVersionOutput -match '(?m)^GitVersion:\s*v?(\d+)\.(\d+)\.(\d+)' -or $cosignVersionOutput -match '(\d+)\.(\d+)\.(\d+)') {
            $cosignVersion = "$($Matches[1]).$($Matches[2]).$($Matches[3])"
        }
        if (-not $cosignVersion) {
            Stop-Install "could not determine cosign version (output: '$($cosignVersionOutput.Trim())'); cosign >=3.1.5 is required - install cosign >=3.1.5 in the WSL distribution and retry"
        }
        $cosignParts = $cosignVersion -split '\.'
        $cosignMajor = [int]$cosignParts[0]; $cosignMinor = [int]$cosignParts[1]; $cosignPatch = [int]$cosignParts[2]
        if ($cosignMajor -lt 3 -or ($cosignMajor -eq 3 -and $cosignMinor -lt 1) -or ($cosignMajor -eq 3 -and $cosignMinor -eq 1 -and $cosignPatch -lt 5)) {
            Stop-Install "cosign v$cosignVersion is too old: bundle verification requires cosign >=3.1.5 - upgrade cosign to >=3.1.5 in the WSL distribution and retry"
        }
        & wsl.exe --exec python3 $securityWsl validate --input $manifestWsl 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { Stop-Install 'release manifest structure validation failed' }
        & wsl.exe --exec cosign verify-blob --bundle $bundleWsl --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' --certificate-identity-regexp $CosignIdentityRegexp $manifestWsl 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { Stop-Install 'Cosign bundle verification failed (issuer/identity pin mismatch or invalid bundle); refusing to fall back' }
        return $manifestHash
    }
    # Key pin + revocation already enforced Windows-side by Test-WindowsPrecheck.
    $manifestWsl = ConvertTo-WslPath $Manifest
    $signatureWsl = ConvertTo-WslPath $Signature
    $trustRootWsl = ConvertTo-WslPath $trustRoot
    $securityWsl = ConvertTo-WslPath $securityScript
    & wsl.exe --exec python3 $securityWsl validate --input $manifestWsl 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { Stop-Install 'release manifest structure validation failed' }
    & wsl.exe --exec openssl pkeyutl -verify -rawin -pubin -inkey $trustRootWsl -in $manifestWsl -sigfile $signatureWsl 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { Stop-Install 'release Ed25519 signature verification failed' }
    return $manifestHash
}

$verifiedManifestHash = Verify-Release
if ($Resume) {
    $checkpointPath = Join-Path ([System.IO.Path]::GetFullPath($DataDir)) 'install-state.json'
    if (-not (Test-Path -LiteralPath $checkpointPath -PathType Leaf)) { Stop-Install 'no installer checkpoint exists to resume' }
    $checkpoint = Get-Content -LiteralPath $checkpointPath -Raw | ConvertFrom-Json
    if ($checkpoint.phase -cne 'needs_restart' -or $checkpoint.mode -cne $Mode -or $checkpoint.manifest_sha256 -cne $verifiedManifestHash) {
        Stop-Install 'installer checkpoint does not match this signed manifest and mode'
    }
    if ([System.IO.Path]::GetFullPath($checkpoint.data_dir) -cne [System.IO.Path]::GetFullPath($DataDir)) {
        Stop-Install 'installer checkpoint data directory changed; start a new installation explicitly'
    }
}
if ($VerifyOnly) {
    Write-Output "Verified signed Red2PR release $(Get-ManifestField $script:releaseDocument 'version')."
    exit 0
}

$os = Get-CimInstance -ClassName Win32_OperatingSystem
$computer = Get-CimInstance -ClassName Win32_ComputerSystem
$minimumsDocument = Get-ManifestField $script:releaseDocument 'minimums'
$minimum = if ($minimumsDocument) { Get-ManifestField $minimumsDocument 'windows' } else { $null }
if (-not $minimum) { Stop-Install 'release manifest has no windows minimums profile' }
if ([int]$os.BuildNumber -lt [int]$minimum.build) { Stop-Install "Windows build $($minimum.build) or newer is required" }
if ([string]$computer.SystemType -notmatch 'x64-based') { Stop-Install 'this release requires x86_64 Windows' }
if ([int]$computer.NumberOfLogicalProcessors -lt [int]$minimum.cpus) { Stop-Install "host requires at least $($minimum.cpus) CPUs" }
if ([long]$computer.TotalPhysicalMemory -lt [long]$minimum.ram_bytes) { Stop-Install "host requires at least $($minimum.ram_bytes) bytes of memory" }
$drive = [System.IO.Path]::GetPathRoot([System.IO.Path]::GetFullPath($DataDir))
$disk = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='$($drive.TrimEnd('\'))'" -ErrorAction SilentlyContinue
if (-not $disk) { Stop-Install "cannot determine free space on drive '$drive' for the checkpoint directory" }
if ([long]$disk.FreeSpace -lt [long]$minimum.disk_bytes) { Stop-Install "data volume requires at least $($minimum.disk_bytes) free bytes" }

$scriptWsl = ConvertTo-WslPath $installScript
$manifestWsl = ConvertTo-WslPath $Manifest
# ADR-058 split: $DataDir (Windows, ProgramData) holds only the reboot
# checkpoint. The Linux data dir inside WSL is -WslDataDir when given,
# else install.sh's Linux default ($HOME/.local/share/red2pr for
# unprivileged users). No wslpath conversion of a possibly-missing
# Windows directory is attempted.
$arguments = @('--exec', 'bash', $scriptWsl, '--mode', $Mode, '--manifest', $manifestWsl, '--verify-mode', $VerifyMode)
if ($WslDataDir) { $arguments += @('--data-dir', $WslDataDir) }
if ($VerifyMode -eq 'cosign') {
    $arguments += @('--cosign-bundle', (ConvertTo-WslPath $CosignBundle))
} else {
    $arguments += @('--signature', (ConvertTo-WslPath $Signature))
}
if ($Upgrade) { $arguments += '--upgrade' }
if ($Rollback) { $arguments += '--rollback' }
if ($Uninstall) { $arguments += '--uninstall' }
if ($Purge) { $arguments += '--purge' }
if ($ConfirmPurge) { $arguments += '--confirm-purge' }
if ($DryRun) { $arguments += '--dry-run' }
# ADR-058: forward scalar RED2PR_* operator settings into WSL via WSLENV
# (Windows -> WSL direction). Path-valued RED2PR_* settings are never
# forwarded: Windows paths are meaningless inside the distribution.
$wslEnvNames = @('RED2PR_FQDN', 'RED2PR_HTTP_PORT', 'RED2PR_HTTPS_PORT', 'RED2PR_MTLS_PORT', 'RED2PR_BOOTSTRAP_PORT', 'RED2PR_MTLS_BIND_ADDRESS', 'RED2PR_CONTROL_URL', 'RED2PR_WORKER_NETWORK')
$presentWslEnv = @($wslEnvNames | Where-Object { Test-Path "env:$($_)" })
if ($presentWslEnv.Count -gt 0) {
    $wslEnvParts = @()
    if ($env:WSLENV) { $wslEnvParts += @($env:WSLENV.Split(':') | Where-Object { $_ }) }
    foreach ($envName in $presentWslEnv) {
        if ($wslEnvParts -notcontains $envName) { $wslEnvParts += $envName }
    }
    $env:WSLENV = ($wslEnvParts -join ':')
}
# The offline signature and Windows prerequisites were checked before launching Bash.
& wsl.exe @arguments
$exitCode = $LASTEXITCODE
if ($exitCode -ne 0) { Stop-Install "WSL installer failed with exit code $exitCode" $exitCode }
if ($Resume) {
    $checkpointPath = Join-Path ([System.IO.Path]::GetFullPath($DataDir)) 'install-state.json'
    if (Test-Path -LiteralPath $checkpointPath -PathType Leaf) { Remove-Item -LiteralPath $checkpointPath -Force }
}
exit 0
