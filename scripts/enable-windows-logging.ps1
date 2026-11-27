<#
.SYNOPSIS
  Turn on the Windows audit and PowerShell logging that the lab needs.

.DESCRIPTION
  Run this script in the victim VM, as an administrator.
  It sets the audit policy, adds the command line to event 4688, and turns on
  PowerShell script block and module logging. Then it shows each setting.
  You can run it again. It sets the same values each time.

.EXAMPLE
  In the VM, in an elevated PowerShell window:
    Set-ExecutionPolicy Bypass -Scope Process -Force
    .\enable-windows-logging.ps1

  From your computer, without RDP (the script runs as SYSTEM):
    az vm run-command invoke -g rg-siem-lab -n vm-victim01 `
      --command-id RunPowerShellScript --scripts @enable-windows-logging.ps1
#>

$ErrorActionPreference = 'Stop'

# --- Stop if the script does not run as an administrator
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error 'Run this script in an elevated PowerShell window (Run as administrator).'
    exit 1
}

# --- 1. Audit policy
# Subcategory names are in English. On a Windows image in another language, they are different.
$audit = @(
    @{ Name = 'Process Creation';           Success = $true; Failure = $false; Events = '4688' },
    @{ Name = 'User Account Management';    Success = $true; Failure = $true;  Events = '4720, 4722, 4724, 4726' },
    @{ Name = 'Security Group Management';  Success = $true; Failure = $false; Events = '4732, 4728' },
    @{ Name = 'Logon';                      Success = $true; Failure = $true;  Events = '4624, 4625' },
    @{ Name = 'Other Object Access Events'; Success = $true; Failure = $false; Events = '4698, 4702' }
)

foreach ($a in $audit) {
    $s = if ($a.Success) { 'enable' } else { 'disable' }
    $f = if ($a.Failure) { 'enable' } else { 'disable' }
    auditpol /set /subcategory:"$($a.Name)" /success:$s /failure:$f | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol failed for '$($a.Name)'." }
}

# --- 2. Registry settings
function Set-RegDword($Path, $Name, $Value) {
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
}

# Include the command line in event 4688
Set-RegDword 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled' 1

# PowerShell script block logging (event 4104)
Set-RegDword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' 1

# PowerShell module logging for all modules (event 4103)
Set-RegDword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' 'EnableModuleLogging' 1
$modNames = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames'
if (-not (Test-Path $modNames)) { New-Item -Path $modNames -Force | Out-Null }
New-ItemProperty -Path $modNames -Name '*' -Value '*' -PropertyType String -Force | Out-Null

# --- 3. Show the result
Write-Host ''
Write-Host 'Audit policy' -ForegroundColor Cyan
$ok = $true
foreach ($a in $audit) {
    # /r gives CSV output. Read the row of this subcategory, not the category line.
    $row = auditpol /get /subcategory:"$($a.Name)" /r | ConvertFrom-Csv |
        Where-Object { $_.Subcategory -eq $a.Name } | Select-Object -First 1
    $have = if ($row) { $row.'Inclusion Setting' } else { '(not found)' }
    $want = if ($a.Failure) { 'Success and Failure' } else { 'Success' }
    $pass = ($have -eq $want)
    if (-not $pass) { $ok = $false }
    '{0,-4} {1,-28} {2,-20} events {3}' -f ($(if ($pass) { 'OK' } else { 'FAIL' })), $a.Name, $have, $a.Events
}

Write-Host ''
Write-Host 'Registry settings' -ForegroundColor Cyan
$checks = @(
    @{ Label = 'Command line in 4688';    Path = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; Name = 'ProcessCreationIncludeCmdLine_Enabled'; Want = 1 },
    @{ Label = 'Script block logging';    Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; Name = 'EnableScriptBlockLogging'; Want = 1 },
    @{ Label = 'Module logging';          Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'; Name = 'EnableModuleLogging'; Want = 1 },
    @{ Label = 'Module logging: modules'; Path = $modNames; Name = '*'; Want = '*' }
)
foreach ($c in $checks) {
    $v = (Get-ItemProperty -Path $c.Path -Name $c.Name -ErrorAction SilentlyContinue).$($c.Name)
    $pass = ($v -eq $c.Want)
    if (-not $pass) { $ok = $false }
    '{0,-4} {1,-28} = {2}' -f ($(if ($pass) { 'OK' } else { 'FAIL' })), $c.Label, $v
}

Write-Host ''
if ($ok) {
    Write-Host 'All logging settings are on.' -ForegroundColor Green
    exit 0
} else {
    Write-Host 'One or more settings failed. Read the FAIL lines above.' -ForegroundColor Red
    exit 1
}
