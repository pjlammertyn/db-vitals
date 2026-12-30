# SPDX-License-Identifier: MPL-2.0
<#
.SYNOPSIS
Registers or updates the db-vitals Windows Service with least-privilege NTFS ACLs.
.DESCRIPTION
Hardens config, secrets, and data directories (SYSTEM, Administrators, and the service account only),
validates fail-closed remote startup flags, and registers automatic restart recovery.
#>
param(
  [string]$BinDir = "C:\Program Files\DBVitals\bin",
  [string]$ConfigDir = "C:\ProgramData\DBVitals\config",
  [string]$DataDir = "C:\ProgramData\DBVitals\data",
  [string]$SecretsDir = "C:\ProgramData\DBVitals\secrets",
  [string]$ServiceAccount = "NT SERVICE\DBVitalsServer",
  [string]$Addr = "127.0.0.1:8080",
  [string]$AllowedOrigin = "",
  [string]$TlsCert = "",
  [string]$TlsKey = "",
  [string]$MtlsCa = "",
  [string]$DataKeyEnv = "",
  [string]$ConfigFile = "",
  [switch]$AllowRemote,
  [switch]$McpEnabled,
  [string]$McpAddr = "127.0.0.1:8081"
)

$ErrorActionPreference = "Stop"

$serviceName = "DBVitalsServer"
$displayName = "db-vitals Read-Only Database Monitor"
$exe = Join-Path $BinDir "db-vitals-server.exe"

if (-not (Test-Path $exe)) {
  throw "Executable not found: $exe"
}

if ($AllowRemote) {
  if (-not $TlsCert -or -not $TlsKey) {
    throw "-AllowRemote requires both -TlsCert and -TlsKey (fail-closed per docs/configuration.md)."
  }
  if (-not $AllowedOrigin -or $AllowedOrigin -eq "*") {
    throw "-AllowRemote requires an exact -AllowedOrigin (never '*')."
  }
}

# Harden NTFS ACLs: only SYSTEM (S-1-5-18), Administrators (S-1-5-32-544), and the service account.
function Set-StrictACL {
  param(
    [string]$TargetPath,
    [bool]$IsDir,
    [string]$Account = $ServiceAccount,
    [string]$FileRight = "F"
  )
  if ($IsDir -and -not (Test-Path $TargetPath)) {
    New-Item -ItemType Directory -Force -Path $TargetPath | Out-Null
  }
  if (Test-Path $TargetPath) {
    $inherit = if ($IsDir) { "(OI)(CI)$FileRight" } else { $FileRight }
    $adminInherit = if ($IsDir) { "(OI)(CI)F" } else { "F" }
    icacls $TargetPath /inheritance:r /grant:r "*S-1-5-18:$adminInherit" "*S-1-5-32-544:$adminInherit" | Out-Null
    if ($Account -and $Account -ne "NT AUTHORITY\SYSTEM") {
      icacls $TargetPath /grant "${Account}:$inherit" | Out-Null
    }
    Write-Host "Applied strict NTFS ACL on $TargetPath"
  }
}

Set-StrictACL -TargetPath $ConfigDir -IsDir $true -Account $ServiceAccount -FileRight "RX"
Set-StrictACL -TargetPath $SecretsDir -IsDir $true -Account $ServiceAccount -FileRight "RX"
Set-StrictACL -TargetPath $DataDir -IsDir $true -Account $ServiceAccount -FileRight "F"

$argsList = @(
  "--addr=$Addr",
  "--data-dir=`"$DataDir`""
)
if ($AllowRemote) { $argsList += "--allow-remote" }
if ($AllowedOrigin) { $argsList += "--allowed-origin=`"$AllowedOrigin`"" }
if ($TlsCert) { $argsList += "--tls-cert=`"$TlsCert`"" }
if ($TlsKey) { $argsList += "--tls-key=`"$TlsKey`"" }
if ($MtlsCa) { $argsList += "--mtls-ca=`"$MtlsCa`"" }
if ($DataKeyEnv) { $argsList += "--data-key-env=$DataKeyEnv" }
if ($ConfigFile) {
  $argsList += "--config-file=`"$ConfigFile`""
  if (Test-Path $ConfigFile) {
    Set-StrictACL -TargetPath $ConfigFile -IsDir $false -Account $ServiceAccount -FileRight "R"
  }
}
if ($McpEnabled) {
  $argsList += "--mcp-enabled"
  $argsList += "--mcp-addr=$McpAddr"
}

$binPath = "`"$exe`" " + ($argsList -join " ")
$existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($existing) {
  sc.exe config $serviceName binPath= $binPath start= auto obj= $ServiceAccount | Out-Null
} else {
  New-Service -Name $serviceName -DisplayName $displayName -BinaryPathName $binPath -StartupType Automatic | Out-Null
  sc.exe config $serviceName obj= $ServiceAccount | Out-Null
}
sc.exe sidtype $serviceName unrestricted | Out-Null
sc.exe failure $serviceName reset= 86400 actions= restart/5000/restart/15000/restart/30000 | Out-Null

Write-Host "Configured service $serviceName (account=$ServiceAccount) -> $binPath"
Write-Host "Next: set machine or service environment variables (e.g. DB_VITALS_AUTH_TOKEN_FILE, DB_VITALS_DATA_KEY_FILE, target *_DSN_FILE) pointing inside $SecretsDir."
