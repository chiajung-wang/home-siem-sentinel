<#
.SYNOPSIS
  Download, verify, and install Sysmon with a community configuration.

.DESCRIPTION
  Run this script in the victim VM, as an administrator. It needs internet access.
  1. Downloads Sysmon from Microsoft Sysinternals to C:\Tools\Sysmon.
  2. Checks that the Microsoft digital signature on Sysmon is valid.
  3. Downloads the configuration that you choose.
  4. Installs Sysmon. If Sysmon is already installed, it loads the new configuration.
  5. Shows OK or FAIL for the service, the driver, and the event log.
  You can run it again. Use it again to change the configuration.

.PARAMETER Config
  SwiftOnSecurity (default): easy to read, less noise, less cost.
  Olaf: olafhartong sysmon-modular. More coverage, mapped to ATT&CK, more data.

.EXAMPLE
  .\install-sysmon.ps1
  .\install-sysmon.ps1 -Config Olaf
#>
param(
    [ValidateSet('SwiftOnSecurity', 'Olaf')]
    [string]$Config = 'SwiftOnSecurity'
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # makes Invoke-WebRequest much faster
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# --- Stop if the script does not run as an administrator
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error 'Run this script in an elevated PowerShell window (Run as administrator).'
    exit 1
}

$dir       = 'C:\Tools\Sysmon'
$zipUrl    = 'https://download.sysinternals.com/files/Sysmon.zip'
$configUrl = @{
    SwiftOnSecurity = 'https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml'
    Olaf            = 'https://raw.githubusercontent.com/olafhartong/sysmon-modular/master/sysmonconfig.xml'
}[$Config]
$configFile = Join-Path $dir 'sysmonconfig.xml'

# --- 1. Download and extract Sysmon
New-Item -ItemType Directory -Path $dir -Force | Out-Null
$zip = Join-Path $dir 'Sysmon.zip'
Write-Host "Downloading Sysmon from $zipUrl"
Invoke-WebRequest -Uri $zipUrl -OutFile $zip -UseBasicParsing
Expand-Archive -Path $zip -DestinationPath $dir -Force

# Choose the binary for the CPU of the VM
$exeName = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'Sysmon64a.exe' } else { 'Sysmon64.exe' }
$exe = Join-Path $dir $exeName
if (-not (Test-Path $exe)) { throw "$exeName is not in the downloaded file." }

# --- 2. Check the digital signature
$sig = Get-AuthenticodeSignature -FilePath $exe
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
    throw "The signature on $exeName is not a valid Microsoft signature (status: $($sig.Status)). Do not install it."
}
Write-Host "Signature OK: $($sig.SignerCertificate.Subject)"

# --- 3. Download the configuration
Write-Host "Downloading the $Config configuration"
Invoke-WebRequest -Uri $configUrl -OutFile $configFile -UseBasicParsing
try { [xml](Get-Content -Raw $configFile) | Out-Null }
catch { throw "The configuration file is not valid XML: $configFile" }

# --- 4. Install Sysmon, or load the new configuration
# Sysmon writes its banner to stderr. In Windows PowerShell 5.1, stderr text from a
# program becomes an error record, and 'Stop' would end the script. So run Sysmon with
# 'Continue', and use only the exit code to decide success.
function Invoke-Sysmon([string[]]$SysmonArgs) {
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $exe @SysmonArgs 2>&1 | ForEach-Object { Write-Host "  $_" }
        return $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $old
    }
}

$service = Get-Service -Name 'Sysmon64', 'Sysmon64a', 'Sysmon' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($service) {
    Write-Host "Sysmon is already installed ($($service.Name)). Loading the new configuration."
    $code = Invoke-Sysmon @('-c', $configFile)
} else {
    Write-Host 'Installing Sysmon'
    $code = Invoke-Sysmon @('-accepteula', '-i', $configFile)
}
if ($code -ne 0) { throw "Sysmon exited with code $code." }

# --- 5. Show the result
Start-Sleep -Seconds 5
Write-Host ''
Write-Host 'Sysmon status' -ForegroundColor Cyan
$ok = $true

$service = Get-Service -Name 'Sysmon64', 'Sysmon64a', 'Sysmon' -ErrorAction SilentlyContinue | Select-Object -First 1
$pass = $service -and $service.Status -eq 'Running'
if (-not $pass) { $ok = $false }
'{0,-4} {1,-24} {2}' -f ($(if ($pass) { 'OK' } else { 'FAIL' })), 'Service', ($(if ($service) { "$($service.Name) $($service.Status)" } else { 'not found' }))

$driver = Get-Service -Name 'SysmonDrv' -ErrorAction SilentlyContinue
$pass = $driver -and $driver.Status -eq 'Running'
if (-not $pass) { $ok = $false }
'{0,-4} {1,-24} {2}' -f ($(if ($pass) { 'OK' } else { 'FAIL' })), 'Driver', ($(if ($driver) { "SysmonDrv $($driver.Status)" } else { 'not found' }))

$events = Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 50 -ErrorAction SilentlyContinue
$pass = [bool]$events
if (-not $pass) { $ok = $false }
'{0,-4} {1,-24} {2}' -f ($(if ($pass) { 'OK' } else { 'FAIL' })), 'Event log', ($(if ($events) { "$(@($events).Count) recent events, newest $($events[0].TimeCreated)" } else { 'no events yet' }))

'{0,-4} {1,-24} {2}' -f 'INFO', 'Configuration', "$Config ($configFile)"

Write-Host ''
if ($ok) {
    Write-Host 'Sysmon is installed and records events.' -ForegroundColor Green
    exit 0
} else {
    Write-Host 'One or more checks failed. Read the FAIL lines above.' -ForegroundColor Red
    exit 1
}
