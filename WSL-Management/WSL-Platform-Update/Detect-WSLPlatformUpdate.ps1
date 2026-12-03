<#
.SYNOPSIS
    Detects whether the installed WSL platform supports the scheduled
    WSL update remediation.

.DESCRIPTION
    Detection script designed for use with Microsoft Intune Remediations.

    Intune controls the execution schedule.

    When a supported WSL installation is detected, this script exits 1
    so that the remediation script runs:

        wsl.exe --update

    After a successful remediation, the remediation script creates a
    remediation-specific marker file. If that marker file is less than
    24 hours old, detection exits 0.

    This prevents an immediate subsequent detection from requesting
    remediation again while allowing future scheduled executions to
    trigger the WSL update remediation.

.INTUNE CONFIGURATION
    Run script in 64-bit PowerShell : Yes
    Recommended schedule            : Weekly

.EXIT CODES
    0 = WSL platform update is not applicable or was recently completed
        - wsl.exe is not present
        - The installed WSL implementation does not return version information
        - A successful WSL update was recorded within the minimum interval

    1 = Run the WSL platform update remediation
        - WSL version information was successfully returned
        - No recent successful remediation marker exists

    2 = Detection failed
        - An unexpected error occurred while evaluating WSL

.NOTES
    This script uses wsl.exe --version to validate that WSL exposes
    platform and component version information.

    It does not attempt to determine whether a newer WSL version is
    available before requesting remediation. The remediation script is
    responsible for running wsl.exe --update.

    The marker file is specific to this WSL Platform Update remediation
    and is used only to prevent repeated remediation within the minimum
    update interval.

    Intune remains responsible for the normal execution schedule.
#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$env:WSL_UTF8 = '1'

$WslExe = Join-Path $env:SystemRoot 'System32\wsl.exe'

# ============================================================
# REMEDIATION MARKER CONFIGURATION
#
# This marker is specific to the WSL Platform Update
# remediation.
#
# The remediation script creates/updates the marker only
# after wsl.exe --update completes successfully.
#
# Intune controls the normal execution schedule. The marker
# simply prevents repeated remediation within this interval.
# ============================================================

$MarkerDirectory = Join-Path $env:ProgramData 'InfoTechEngineered\Remediations\WSLPlatformUpdate'
$MarkerFile = Join-Path $MarkerDirectory 'LastSuccessfulRemediation.marker'
$MinimumUpdateIntervalHours = 24

# ============================================================
# FUNCTION: ConvertFrom-WSLOutput
#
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
# ============================================================

function Invoke-WSLCommand {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments
    )

    $Output = & $WslExe @Arguments 2>&1
    $ExitCode = $LASTEXITCODE

    $CleanOutput = @(
        ConvertFrom-WSLOutput -InputObject $Output
    )

    return [PSCustomObject]@{
        Output   = ($CleanOutput -join "`n")
        ExitCode = $ExitCode
    }
}

# ============================================================
# VERIFY WSL.EXE EXISTS
# ============================================================

if (-not (Test-Path -Path $WslExe -PathType Leaf)) {
    Write-Output 'Not applicable: wsl.exe is not present.'
    exit 0
}

try {
    # ========================================================
    # QUERY WSL VERSION INFORMATION
    # ========================================================

    $VersionResult = Invoke-WSLCommand `
        -Arguments @('--version')

    # ========================================================
    # VERIFY WSL.EXE --VERSION COMPLETED SUCCESSFULLY
    # ========================================================

    if ($VersionResult.ExitCode -ne 0) {
        Write-Output "Not applicable: WSL version information could not be retrieved. ExitCode=$($VersionResult.ExitCode)"
        exit 0
    }

    # ========================================================
    # VALIDATE VERSION OUTPUT
    #
    # Do not rely exclusively on an English-language
    # 'WSL version:' label. A successful --version invocation
    # that returns content is sufficient for this scheduled
    # remediation design.
    # ========================================================

    if ([System.String]::IsNullOrWhiteSpace($VersionResult.Output)) {
        Write-Output 'Not applicable: wsl.exe --version returned no version information.'
        exit 0
    }

    # ========================================================
    # CAPTURE VERSION SUMMARY
    # ========================================================

    $VersionSummary = (
        ($VersionResult.Output -split "`r?`n" |
            Select-Object -First 1).Trim()
    )

    # ========================================================
    # CHECK WSL PLATFORM UPDATE REMEDIATION MARKER
    #
    # If the WSL Platform Update remediation completed
    # successfully within the minimum interval, report the
    # device as compliant.
    # ========================================================

    if (Test-Path -Path $MarkerFile -PathType Leaf) {
        $Marker = Get-Item -Path $MarkerFile -ErrorAction Stop

        $NextUpdateCheck = $Marker.LastWriteTime.AddHours(
            $MinimumUpdateIntervalHours
        )

        if ((Get-Date) -lt $NextUpdateCheck) {
            Write-Output "Compliant: WSL platform update remediation was recently completed. LastUpdate=$($Marker.LastWriteTime); Detected=$VersionSummary"
            exit 0
        }
    }

    # ========================================================
    # WSL PLATFORM UPDATE REMEDIATION REQUIRED
    #
    # Either:
    #   - No WSL Platform Update remediation marker exists
    #   - The existing marker is older than the minimum
    #     update interval
    #
    # Exit 1 intentionally causes Intune Remediations to run
    # the associated remediation script.
    # ========================================================

    Write-Output "Remediation required: Scheduled WSL platform update check is due. Detected=$VersionSummary"
    exit 1
}
catch {
    Write-Output "Detection failed while querying WSL: $($_.Exception.Message)"
    exit 2
}