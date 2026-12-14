#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Utwardzanie lokalnych polityk kont i rejestru Windows 10 wg CIS Benchmark v4.0.0.
.DESCRIPTION
    Wdraza 8 kontroli CIS (Wazuh SCA ID: 15500, 15502, 15503, 15505, 15506, 15507, 15508, 15510),
    mapowanych na mitygacje MITRE ATT&CK M1027, M1036 oraz M1018, a nastepnie restartuje
    Wazuh Agent w celu wymuszenia ponownego audytu SCA.
#>

$ErrorActionPreference = "Stop"

# 1. Polityka hasel (CIS 15500, 15502, 15503 | MITRE M1027)
net accounts /uniquepw:24 /minpwage:1 /minpwlen:14

# 2. Polityka blokady konta (CIS 15507, 15506, 15508 | MITRE M1036)
# Kolejnosc wymagana przez Windows
net accounts /lockoutthreshold:5
net accounts /lockoutduration:15
net accounts /lockoutwindow:15

# 3. Utwardzenie rejestru: dlugie hasla oraz blokada kont Microsoft (CIS 15505, 15510 | MITRE M1027, M1018)
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SAM" -Name "RelaxMinimumPasswordLengthLimits" -Value 1 -Type DWord
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "NoConnectedUser" -Value 3 -Type DWord

# 4. Weryfikacja i wymuszenie ponownego skanu Wazuh SCA
net accounts
Restart-Service -Name WazuhSvc