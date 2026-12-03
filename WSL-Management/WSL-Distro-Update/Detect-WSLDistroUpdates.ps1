<#
.SYNOPSIS
    Detects pending package updates in user-owned WSL distributions.

.DESCRIPTION
    Detection script designed for use with Microsoft Intune Remediations.

    The script:
      - Verifies that WSL is installed and operational
      - Enumerates WSL distributions registered to the logged-on user
      - Excludes known infrastructure distributions
      - Detects the Linux package manager used by each distribution
      - Refreshes repository metadata using unattended options
      - Counts pending package updates
      - Returns an Intune-compatible exit code

    Supported package managers:
      - apt     : Ubuntu, Debian, Kali, and related distributions
      - dnf     : Fedora, RHEL, Rocky Linux, AlmaLinux, and related distributions
      - yum     : Older RHEL and CentOS-based distributions
      - zypper  : SUSE and openSUSE
      - apk     : Alpine Linux
      - pacman  : Arch Linux and Arch-based distributions

    Arch Linux detection uses checkupdates from pacman-contrib. The script
    deliberately does not run pacman -Sy because refreshing the package
    database without completing a full upgrade can create a partial-upgrade
    condition.

.INTUNE CONFIGURATION
    Run this script using logged-on credentials : Yes
    Run script in 64-bit PowerShell             : Yes
    Recommended schedule                        : Weekly
    Assignment                                  : Approved WSL user population

.EXIT CODES
    0 = Compliant or not applicable
        - WSL is not installed
        - No applicable distributions exist
        - No package updates are pending

    1 = Remediation required
        - One or more package updates are confirmed pending

    2 = Detection failed
        - WSL status could not be queried
        - WSL distributions could not be enumerated
        - A distribution could not be evaluated
        - Package update results could not be validated

.NOTES
    WSL distributions are registered per Windows user. This script must run
    in the logged-on user's context to enumerate that user's distributions.

    Known infrastructure distributions such as docker-desktop, Podman, and
    Rancher Desktop are intentionally excluded from servicing.
#>

[CmdletBinding()]
param()

# ============================================================
# SCRIPT CONFIGURATION
# ============================================================

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$env:WSL_UTF8 = '1'

$WslExe = Join-Path $env:SystemRoot 'System32\wsl.exe'

$ExcludedDistributions = @(
    'docker-desktop'
    'docker-desktop-data'
    'podman-machine-default'
    'rancher-desktop'
    'rancher-desktop-data'
)

# ============================================================
# FUNCTION: ConvertFrom-WSLOutput
# Removes NULL characters sometimes present when Windows
# PowerShell 5.1 captures output from wsl.exe.
# ============================================================

function ConvertFrom-WSLOutput {
    [CmdletBinding()]
    param(
        [Parameter()]
        [AllowNull()]
        [object[]]$InputObject
    )

    $Results = @()

    foreach ($Item in @($InputObject)) {
        if ($null -eq $Item) {
            continue
        }

        $CleanItem = ($Item.ToString() -replace [char]0, '').Trim()

        if (-not [System.String]::IsNullOrWhiteSpace($CleanItem)) {
            $Results += $CleanItem
        }
    }

    return $Results
}

# ============================================================
# FUNCTION: Invoke-WSLCommand
# Executes a Linux shell command as Linux root inside a specific
# WSL distribution and returns output plus the Linux exit code.
# ============================================================

function Invoke-WSLCommand {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Distribution,

        [Parameter(Mandatory = $true)]
        [string]$LinuxCommand
    )

    $Output = & $WslExe `
        --distribution $Distribution `
        --user root `
        --exec sh -lc $LinuxCommand 2>&1

    $ExitCode = $LASTEXITCODE
    $CleanOutput = @(ConvertFrom-WSLOutput -InputObject $Output)

    return [PSCustomObject]@{
        Output   = ($CleanOutput -join "`n")
        ExitCode = $ExitCode
    }
}

# ============================================================
# FUNCTION: Get-PackageManager
# Determines the package manager used by a WSL distribution.
# ============================================================

function Get-PackageManager {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Distribution
    )

    $LinuxCommand = 'if command -v apt-get >/dev/null 2>&1; then echo apt; elif command -v dnf >/dev/null 2>&1; then echo dnf; elif command -v yum >/dev/null 2>&1; then echo yum; elif command -v zypper >/dev/null 2>&1; then echo zypper; elif command -v apk >/dev/null 2>&1; then echo apk; elif command -v pacman >/dev/null 2>&1; then echo pacman; else echo unsupported; fi'

    $Result = Invoke-WSLCommand `
        -Distribution $Distribution `
        -LinuxCommand $LinuxCommand

    if (
        $Result.ExitCode -ne 0 -or
        [System.String]::IsNullOrWhiteSpace($Result.Output)
    ) {
        return $null
    }

    return (
        ($Result.Output -split "`r?`n" |
            Select-Object -Last 1).Trim()
    )
}

# ============================================================
# FUNCTION: Get-CompactText
# Reduces verbose package-manager output before returning errors
# to the Intune reporting interface.
# ============================================================

function Get-CompactText {
    [CmdletBinding()]
    param(
        [Parameter()]
        [AllowNull()]
        [string]$Text,

        [Parameter()]
        [ValidateRange(1, 10000)]
        [int]$MaximumLength = 300
    )

    if ([System.String]::IsNullOrWhiteSpace($Text)) {
        return ''
    }

    $Compact = ($Text -replace '\s+', ' ').Trim()

    if ($Compact.Length -gt $MaximumLength) {
        return ($Compact.Substring(0, $MaximumLength) + '...')
    }

    return $Compact
}

# ============================================================
# VERIFY WSL.EXE EXISTS
# wsl.exe can exist on Windows even when the WSL product itself
# is not installed, so this is only the first applicability test.
# ============================================================

if (-not (Test-Path -Path $WslExe -PathType Leaf)) {
    Write-Output 'Not applicable: WSL is not installed.'
    exit 0
}

try {
    # ========================================================
    # VERIFY WSL IS INSTALLED AND OPERATIONAL
    # ========================================================

    $WslStatusOutput = & $WslExe --status 2>&1
    $WslStatusExitCode = $LASTEXITCODE

    $WslStatusText = (
        @(ConvertFrom-WSLOutput -InputObject $WslStatusOutput) -join ' '
    )

    if ($WslStatusExitCode -ne 0) {
        if (
            $WslStatusText -match
            '(?i)(Windows Subsystem for Linux is not installed|wsl.exe --install|wsl --install)'
        ) {
            Write-Output 'Not applicable: WSL is not installed.'
            exit 0
        }

        Write-Output "Detection failed: Unable to query WSL status. ExitCode=$WslStatusExitCode; Output=$WslStatusText"
        exit 2
    }

    # ========================================================
    # ENUMERATE CURRENT USER'S WSL DISTRIBUTIONS
    # ========================================================

    $RawDistributions = & $WslExe --list --quiet 2>&1
    $ListExitCode = $LASTEXITCODE

    if ($ListExitCode -ne 0) {
        $ListOutput = @(
            ConvertFrom-WSLOutput -InputObject $RawDistributions
        ) -join '; '

        Write-Output "Detection failed: WSL distributions could not be enumerated. ExitCode=$ListExitCode; Output=$ListOutput"
        exit 2
    }

    # ========================================================
    # CLEAN AND FILTER DISTRIBUTION LIST
    # ========================================================

    $AllDistributions = @(
        ConvertFrom-WSLOutput -InputObject $RawDistributions
    )

    $Distributions = @(
        $AllDistributions |
            Where-Object {
                $_ -notin $ExcludedDistributions
            }
    )

    if ($Distributions.Count -eq 0) {
        Write-Output 'Compliant: No applicable WSL distributions were found for the current user.'
        exit 0
    }

    # ========================================================
    # INITIALIZE RESULTS
    # ========================================================

    $PendingUpdates = @()
    $Failures = @()

    # ========================================================
    # PROCESS EACH WSL DISTRIBUTION
    # ========================================================

    foreach ($Distribution in $Distributions) {
        $PackageManager = Get-PackageManager `
            -Distribution $Distribution

        if ([System.String]::IsNullOrWhiteSpace($PackageManager)) {
            $Failures += "${Distribution}: package manager detection failed"
            continue
        }

        if ($PackageManager -eq 'unsupported') {
            $Failures += "${Distribution}: no supported package manager was found"
            continue
        }

        # ====================================================
        # BUILD PACKAGE UPDATE DETECTION COMMAND
        # ====================================================

        switch ($PackageManager) {
            'apt' {
                $LinuxCommand = 'export DEBIAN_FRONTEND=noninteractive; apt-get -o Acquire::Retries=2 -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 update -qq >/dev/null 2>&1 || exit 1; apt-get -s upgrade 2>/dev/null | awk ''/^Inst / {count++} END {print count+0}'''
            }

            'dnf' {
                $LinuxCommand = 'dnf -q makecache --refresh >/dev/null 2>&1 || exit 1; temp_file=$(mktemp) || exit 1; trap ''rm -f "$temp_file"'' EXIT; dnf -q check-update >"$temp_file" 2>&1; rc=$?; if [ "$rc" -eq 0 ]; then echo 0; elif [ "$rc" -eq 100 ]; then awk ''BEGIN {count=0} /^[[:alnum:]_.+-]+[[:space:]]+[[:alnum:]_.:+-]+[[:space:]]+/ {count++} END {print count}'' "$temp_file"; else cat "$temp_file" >&2; exit "$rc"; fi'
            }

            'yum' {
                $LinuxCommand = 'yum -q makecache >/dev/null 2>&1 || exit 1; temp_file=$(mktemp) || exit 1; trap ''rm -f "$temp_file"'' EXIT; yum -q check-update >"$temp_file" 2>&1; rc=$?; if [ "$rc" -eq 0 ]; then echo 0; elif [ "$rc" -eq 100 ]; then awk ''BEGIN {count=0} /^[[:alnum:]_.+-]+[[:space:]]+[[:alnum:]_.:+-]+[[:space:]]+/ {count++} END {print count}'' "$temp_file"; else cat "$temp_file" >&2; exit "$rc"; fi'
            }

            'zypper' {
                $LinuxCommand = 'zypper --non-interactive refresh >/dev/null 2>&1 || exit 1; zypper --non-interactive list-updates 2>/dev/null | awk -F''|'' ''/^v[[:space:]]*\|/ {count++} END {print count+0}'''
            }

            'apk' {
                $LinuxCommand = 'apk update --no-progress >/dev/null 2>&1 || exit 1; apk version -l ''<'' 2>/dev/null | wc -l | tr -d ''[:space:]'''
            }

            'pacman' {
                $LinuxCommand = 'if ! command -v checkupdates >/dev/null 2>&1; then echo "pacman-contrib/checkupdates is required" >&2; exit 1; fi; temp_file=$(mktemp) || exit 1; trap ''rm -f "$temp_file"'' EXIT; checkupdates >"$temp_file" 2>&1; rc=$?; if [ "$rc" -eq 0 ]; then grep -c ''.'' "$temp_file"; elif [ "$rc" -eq 2 ]; then echo 0; else cat "$temp_file" >&2; exit "$rc"; fi'
            }

            default {
                $Failures += "${Distribution}: unsupported package manager '$PackageManager'"
                continue
            }
        }

        # ====================================================
        # RUN UPDATE DETECTION
        # ====================================================

        $Result = Invoke-WSLCommand `
            -Distribution $Distribution `
            -LinuxCommand $LinuxCommand

        if ($Result.ExitCode -ne 0) {
            $FailureOutput = Get-CompactText `
                -Text $Result.Output `
                -MaximumLength 300

            if ([System.String]::IsNullOrWhiteSpace($FailureOutput)) {
                $FailureOutput = "Linux detection command returned exit code $($Result.ExitCode)"
            }

            $Failures += "${Distribution}: update detection failed; $FailureOutput"
            continue
        }

        # ====================================================
        # VALIDATE UPDATE COUNT
        # ====================================================

        $CountText = (
            ($Result.Output -split "`r?`n" |
                Select-Object -Last 1).Trim()
        )

        $PendingCount = 0

        if (
            -not [System.Int32]::TryParse(
                $CountText,
                [ref]$PendingCount
            )
        ) {
            $Failures += "${Distribution}: invalid update count '$CountText'"
            continue
        }

        if ($PendingCount -lt 0) {
            $Failures += "${Distribution}: invalid negative update count '$PendingCount'"
            continue
        }

        if ($PendingCount -gt 0) {
            $PendingUpdates += "${Distribution}=$PendingCount"
        }
    }

    # ========================================================
    # RETURN INTUNE DETECTION RESULT
    # ========================================================

    if ($Failures.Count -gt 0) {
        $FailureSummary = $Failures -join '; '

        if ($FailureSummary.Length -gt 1500) {
            $FailureSummary = $FailureSummary.Substring(0, 1500) + '...'
        }

        Write-Output "Detection failed: $FailureSummary"
        exit 2
    }

    if ($PendingUpdates.Count -gt 0) {
        Write-Output "Updates pending: $($PendingUpdates -join '; ')"
        exit 1
    }

    Write-Output "Compliant: No package updates are pending across $($Distributions.Count) WSL distribution(s)."
    exit 0
}
catch {
    Write-Output "Detection failed: $($_.Exception.Message)"
    exit 2
}