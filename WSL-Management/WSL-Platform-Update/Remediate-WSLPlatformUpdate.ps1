<#
.SYNOPSIS
    Updates the WSL platform.

.DESCRIPTION
    Remediation script designed for use with Microsoft Intune Remediations.

    Runs wsl.exe --update to allow the WSL update mechanism to determine
    whether a newer WSL platform version is available.

    The script:
      - Verifies that wsl.exe is present
      - Verifies that WSL returns platform and component version information
      - Runs wsl.exe --update
      - Evaluates the update command exit code
      - Verifies that WSL remains operational after the update
      - Returns an Intune-compatible exit code and concise result

    Installation of WSL is outside the scope of this remediation.

.EXIT CODES
    0 = WSL update completed successfully or is not applicable
        - wsl.exe is not present
        - The installed WSL implementation does not return version information
        - wsl.exe --update completed successfully
        - Post-update validation completed successfully

    1 = WSL update failed
        - wsl.exe --update returned a nonzero exit code
        - Post-update validation failed
        - An unexpected remediation error occurred

.NOTES
    This script does not independently determine whether a newer WSL
    platform version is available.

    wsl.exe --update is responsible for determining whether an update
    is available and applying it.
#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$env:WSL_UTF8 = '1'

$WslExe = Join-Path $env:SystemRoot 'System32\wsl.exe'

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
#
# Native applications can write to stderr in a way that
# Windows PowerShell 5.1 represents as ErrorRecord objects.
# Temporarily allow native stderr to be captured so that the
# actual wsl.exe exit code can be evaluated.
# ============================================================

function Invoke-WSLCommand {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments
    )

    $PreviousErrorActionPreference = $ErrorActionPreference

    try {
        $ErrorActionPreference = 'Continue'

        $Output = & $WslExe @Arguments 2>&1
        $ExitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $PreviousErrorActionPreference
    }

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
    Write-Output 'Remediation not applicable: wsl.exe is not present.'
    exit 0
}

try {
    # ========================================================
    # VERIFY WSL PLATFORM BEFORE UPDATE
    # ========================================================

    $BeforeResult = Invoke-WSLCommand `
        -Arguments @('--version')

    if (
        $BeforeResult.ExitCode -ne 0 -or
        [System.String]::IsNullOrWhiteSpace($BeforeResult.Output)
    ) {
        Write-Output "Remediation not applicable: WSL platform version information could not be retrieved. ExitCode=$($BeforeResult.ExitCode)"

        if (-not [System.String]::IsNullOrWhiteSpace($BeforeResult.Output)) {
            Write-Output "WSL output: $($BeforeResult.Output)"
        }

        exit 0
    }

    # Keep the first returned version-information line for
    # concise Intune reporting. Do not depend on localized text.
    $BeforeSummary = (
        ($BeforeResult.Output -split "`r?`n" |
            Select-Object -First 1).Trim()
    )

    Write-Output "Before update: $BeforeSummary"

    # ========================================================
    # RUN WSL PLATFORM UPDATE
    # ========================================================

    $UpdateResult = Invoke-WSLCommand `
        -Arguments @('--update')

    if ($UpdateResult.ExitCode -ne 0) {
        if ([System.String]::IsNullOrWhiteSpace($UpdateResult.Output)) {
            $UpdateDetails = 'No additional output returned.'
        }
        else {
            $UpdateDetails = (
                $UpdateResult.Output -replace '\s+', ' '
            ).Trim()

            if ($UpdateDetails.Length -gt 500) {
                $UpdateDetails = (
                    $UpdateDetails.Substring(0, 500) + '...'
                )
            }
        }

        Write-Output "Remediation failed: wsl.exe --update returned exit code $($UpdateResult.ExitCode). Details=$UpdateDetails"
        exit 1
    }

    # ========================================================
    # VALIDATE WSL AFTER UPDATE
    # ========================================================

    $AfterResult = Invoke-WSLCommand `
        -Arguments @('--version')

    if (
        $AfterResult.ExitCode -ne 0 -or
        [System.String]::IsNullOrWhiteSpace($AfterResult.Output)
    ) {
        Write-Output "Remediation failed: WSL update completed, but post-update validation failed. ExitCode=$($AfterResult.ExitCode)"

        if (-not [System.String]::IsNullOrWhiteSpace($AfterResult.Output)) {
            Write-Output "WSL output: $($AfterResult.Output)"
        }

        exit 1
    }

    $AfterSummary = (
        ($AfterResult.Output -split "`r?`n" |
            Select-Object -First 1).Trim()
    )

    # ========================================================
    # REMEDIATION COMPLETED
    # ========================================================

    if ([System.String]::IsNullOrWhiteSpace($UpdateResult.Output)) {
        Write-Output "After update: $AfterSummary"
    }
  else {
    $UpdateSummary = (
        $UpdateResult.Output -replace '\s+', ' '
    ).Trim()

    if ($UpdateSummary.Length -gt 500) {
        $UpdateSummary = (
            $UpdateSummary.Substring(0, 500) + '...'
        )
    }

    Write-Output "After update: $AfterSummary; UpdateResult=$UpdateSummary"
}

    Write-Output 'Remediation completed successfully.'
    exit 0
}
catch {
    Write-Output "Remediation failed: $($_.Exception.Message)"
    exit 1
}