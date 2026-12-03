# Managing WSL with Microsoft Intune

PowerShell scripts accompanying the InfoTechEngineered article covering Windows Subsystem for Linux (WSL) management with Microsoft Intune.

This project separates WSL servicing into two distinct areas:

WSL platform updates
Linux distribution package updates
WSL Platform Update
The WSL-Platform-Update folder contains an Intune Remediations detection and remediation pair for periodically servicing the WSL platform.

The detection script uses the Intune Remediations schedule as the update-check trigger. When an applicable WSL installation is detected, remediation runs:

wsl.exe --update

Microsoft's WSL update mechanism determines whether an update is actually required.

Scripts
Detect-WSLPlatformUpdate.ps1
Remediate-WSLPlatformUpdate.ps1
WSL Distribution Updates
The WSL-Distro-Update folder contains an Intune Remediations detection and remediation pair for maintaining packages inside user-owned WSL distributions.

Supported package managers include:

APT
DNF
YUM
Zypper
APK
Pacman
Known infrastructure distributions used by products such as Docker Desktop, Podman, and Rancher Desktop are excluded from servicing.

Scripts
Detect-WSLDistroUpdates.ps1
Remediate-WSLDistroUpdates.ps1
Intune Configuration
These scripts are intended for Microsoft Intune Remediations.

For distribution servicing, run the scripts using the logged-on user's credentials because WSL distributions are registered per Windows user.

Test all scripts against your supported WSL distributions before production deployment.

More Information
For the complete walkthrough, design decisions, limitations, and implementation details, visit InfoTechEngineered.com.

Disclaimer
These scripts are provided as examples. Review and test them in an appropriate environment before using them in production.
