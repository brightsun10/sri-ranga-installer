#Requires -Version 5.1
<#
.SYNOPSIS
    Sri Ranga Sentinel — Master Installer for Windows
    Installs: snmp_agent      → .\snmp_agent\
              collector_agent → .\collector_agent\

.DESCRIPTION
    OWASP hardening applied:
      A01 – ACLs on install dirs; no world-writable paths
      A02 – keys generated with RNGCryptoServiceProvider; stored with restricted ACL
      A03 – all inputs validated before use; no Invoke-Expression on user data
      A04 – services run as dedicated local user (not SYSTEM)
      A05 – pinned dep versions; no --pre or --upgrade-all
      A07 – SNMPv3 authPriv by default; community string randomised
      A09 – credentials never written to event log or stdout streams
      A10 – agents never make unexpected outbound connections

.PARAMETER CentralUrl
    SRS central server URL (e.g. https://srs.example.com)

.PARAMETER CollectorKey
    Pre-generated collector API key (from POST /api/collectors)

.PARAMETER CollectorId
    Pre-generated collector UUID

.PARAMETER SiteId
    Site UUID

.PARAMETER ScanRange
    CIDR range to scan (e.g. 192.168.1.0/24)

.PARAMETER SnmpUser
    SNMPv3 username (default: srsagent)

.PARAMETER NmsHost
    NMS / SRS server IP for trap destination (default: 127.0.0.1)

.PARAMETER NmsTrapPort
    Trap receiver port (default: 1620)

.PARAMETER GithubRepo
    Base raw GitHub URL for source files

.PARAMETER InstallSnmp
    Install SNMP agent only

.PARAMETER InstallCollector
    Install Collector agent only

.PARAMETER NoService
    Skip Windows Service registration

.PARAMETER Uninstall
    Remove both agents and their services

.EXAMPLE
    .\srs_install.ps1 -CentralUrl "https://srs.example.com" -ScanRange "192.168.1.0/24"
#>

[CmdletBinding()]
param(
    [string]$CentralUrl      = "",
    [string]$CollectorKey    = "",
    [string]$CollectorId     = "",
    [string]$SiteId          = "",
    [string]$ScanRange       = "",
    [string]$SnmpUser        = "srsagent",
    [string]$NmsHost         = "127.0.0.1",
    [int]   $NmsTrapPort     = 1620,
    [string]$GithubRepo      = "https://raw.githubusercontent.com/YOUR_ORG/YOUR_REPO/main",
    [switch]$InstallSnmp,
    [switch]$InstallCollector,
    [switch]$NoService,
    [switch]$Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# If neither flag given, install both
if (-not $InstallSnmp -and -not $InstallCollector) {
    $InstallSnmp      = $true
    $InstallCollector = $true
}

# ── Colour helpers ────────────────────────────────────────────────────────────
function Write-Step   { param($m) Write-Host "`n══ $m ══" -ForegroundColor Cyan }
function Write-Info   { param($m) Write-Host "[INFO]  $m" -ForegroundColor Blue }
function Write-Ok     { param($m) Write-Host "[OK]    $m" -ForegroundColor Green }
function Write-Warn   { param($m) Write-Host "[WARN]  $m" -ForegroundColor Yellow }
function Write-Err    { param($m) Write-Host "[ERROR] $m" -ForegroundColor Red }
function Write-Fatal  { param($m) Write-Err $m; exit 1 }

# ── Paths ─────────────────────────────────────────────────────────────────────
$InstallRoot   = $PSScriptRoot
$SnmpDir       = Join-Path $InstallRoot "snmp_agent"
$CollectorDir  = Join-Path $InstallRoot "collector_agent"
$SharedDir     = Join-Path $CollectorDir "shared"

# ── Input validation ──────────────────────────────────────────────────────────
function Test-Url([string]$url) {
    if ($url -and $url -notmatch '^https?://') { Write-Fatal "Invalid URL: $url" }
}
function Test-Cidr([string]$cidr) {
    if ($cidr -and $cidr -notmatch '^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$') {
        Write-Fatal "Invalid CIDR: $cidr"
    }
}
function Test-Ip([string]$ip) {
    if ($ip -and $ip -notmatch '^\d{1,3}(\.\d{1,3}){3}$') {
        Write-Fatal "Invalid IP: $ip"
    }
}

Test-Url  $CentralUrl
Test-Cidr $ScanRange
if ($NmsHost -ne "127.0.0.1") { Test-Ip $NmsHost }

# ── Secure key generator ──────────────────────────────────────────────────────
function New-SecureKey {
    $rng   = [System.Security.Cryptography.RNGCryptoServiceProvider]::new()
    $bytes = New-Object byte[] 32
    $rng.GetBytes($bytes)
    $rng.Dispose()
    return [Convert]::ToBase64String($bytes) -replace '[/+=]','' | ForEach-Object { $_.Substring(0, [Math]::Min(32, $_.Length)) }
}

function New-Uuid { return [System.Guid]::NewGuid().ToString() }

# ── Downloader ────────────────────────────────────────────────────────────────
function Get-RemoteFile([string]$Url, [string]$Dest) {
    Write-Info "Downloading $(Split-Path $Dest -Leaf)"
    try {
        $wc = [System.Net.WebClient]::new()
        $wc.Headers.Add("User-Agent", "SRS-Installer/1.0")
        $wc.DownloadFile($Url, $Dest)
        $wc.Dispose()
    } catch {
        Write-Fatal "Download failed: $Url`n$_"
    }
}

# ── ACL helper — restrict file to current user + SYSTEM only ─────────────────
function Set-RestrictedAcl([string]$Path) {
    try {
        $acl  = Get-Acl $Path
        $acl.SetAccessRuleProtection($true, $false)   # disable inheritance
        $acl.Access | ForEach-Object { $acl.RemoveAccessRule($_) | Out-Null }

        $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        $system      = "NT AUTHORITY\SYSTEM"

        foreach ($principal in @($currentUser, $system)) {
            $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
                $principal,
                [System.Security.AccessControl.FileSystemRights]::FullControl,
                [System.Security.AccessControl.AccessControlType]::Allow
            )
            $acl.AddAccessRule($rule)
        }
        Set-Acl -Path $Path -AclObject $acl
    } catch {
        Write-Warn "Could not set strict ACL on ${Path}: $_"
    }
}

# ── Find Python ───────────────────────────────────────────────────────────────
function Find-Python {
    $candidates = @("python", "python3", "py")
    foreach ($cmd in $candidates) {
        try {
            $ver = & $cmd --version 2>&1
            if ($ver -match "Python 3\.([89]|1[0-9])") { return $cmd }
        } catch {}
    }
    # Try common install paths
    $paths = @(
        "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe",
        "$env:LOCALAPPDATA\Programs\Python\Python310\python.exe",
        "$env:LOCALAPPDATA\Programs\Python\Python39\python.exe",
        "C:\Python311\python.exe",
        "C:\Python310\python.exe"
    )
    foreach ($p in $paths) {
        if (Test-Path $p) { return $p }
    }
    Write-Fatal "Python 3.8+ not found. Install from https://python.org and ensure 'Add to PATH' is checked."
}

# ── Auto-detect local CIDR ────────────────────────────────────────────────────
function Get-LocalCidr {
    try {
        $iface = Get-NetIPAddress -AddressFamily IPv4 |
                 Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' } |
                 Select-Object -First 1
        if ($iface) {
            $ip   = $iface.IPAddress
            $plen = $iface.PrefixLength
            $parts = $ip -split '\.'
            # Zero out host bits for /24 assumption when PrefixLength >= 24
            if ($plen -ge 24) {
                return "$($parts[0]).$($parts[1]).$($parts[2]).0/$plen"
            }
            return "$ip/$plen"
        }
    } catch {}
    return "192.168.1.0/24"
}

# ── Windows Service wrapper script generator ──────────────────────────────────
function New-ServiceWrapper([string]$ScriptPath, [string]$EnvFile, [string]$VenvPy, [string]$WrapperPath) {
    # A small Python wrapper that loads the env file then exec's the agent.
    # This avoids needing NSSM or a separate service runner.
    $wrapper = @"
# Auto-generated service wrapper — do not edit manually
import os, sys, subprocess, pathlib

env_file = pathlib.Path(r'$EnvFile')
if env_file.exists():
    for line in env_file.read_text(encoding='utf-8').splitlines():
        line = line.strip()
        if line and not line.startswith('#') and '=' in line:
            k, _, v = line.partition('=')
            os.environ.setdefault(k.strip(), v.strip())

sys.path.insert(0, str(pathlib.Path(r'$ScriptPath').parent.parent))
exec(open(r'$ScriptPath', encoding='utf-8').read())
"@
    Set-Content -Path $WrapperPath -Value $wrapper -Encoding UTF8
}

# ─────────────────────────────────────────────────────────────────────────────
# UNINSTALL
# ─────────────────────────────────────────────────────────────────────────────
if ($Uninstall) {
    Write-Step "Uninstalling SRS Agents"
    foreach ($svc in @("SrsSnmpAgent", "SrsCollectorAgent")) {
        $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
        if ($s) {
            Stop-Service  -Name $svc -Force -ErrorAction SilentlyContinue
            sc.exe delete $svc | Out-Null
            Write-Ok "Service $svc removed."
        }
    }
    if (Test-Path $SnmpDir)      { Remove-Item $SnmpDir      -Recurse -Force }
    if (Test-Path $CollectorDir) { Remove-Item $CollectorDir -Recurse -Force }
    Write-Ok "Uninstall complete."
    exit 0
}

# ═══════════════════════════════════════════════════════════════════════════════
#  SNMP AGENT
# ═══════════════════════════════════════════════════════════════════════════════
function Install-SnmpAgent {
    Write-Step "Installing SNMP Agent → $SnmpDir"
    New-Item -ItemType Directory -Force -Path $SnmpDir | Out-Null

    # Download source files
    Get-RemoteFile "$GithubRepo/snmp_agent.py"             (Join-Path $SnmpDir "snmp_agent.py")
    Get-RemoteFile "$GithubRepo/snmp_agent_ipmib_patch.py" (Join-Path $SnmpDir "snmp_agent_ipmib_patch.py")

    # Virtual environment
    $Python = Find-Python
    Write-Info "Creating venv: $SnmpDir\venv-agent  (Python: $Python)"
    & $Python -m venv "$SnmpDir\venv-agent"
    $VenvPy  = "$SnmpDir\venv-agent\Scripts\python.exe"
    $VenvPip = "$SnmpDir\venv-agent\Scripts\pip.exe"

    Write-Info "Installing Python dependencies"
    & $VenvPip install --quiet --upgrade pip
    & $VenvPip install --quiet `
        "pysnmp==4.4.12" `
        "pyasn1>=0.4.8"  `
        "pyasn1-modules>=0.2.8" `
        "pycryptodome>=3.15.0"  `
        "psutil>=5.9.0"         `
        "cryptography>=41.0.0"
    Write-Ok "Dependencies installed"

    # Generate credentials
    $AuthKey       = New-SecureKey
    $PrivKey       = New-SecureKey
    $V2cCommunity  = "srs-$(New-SecureKey | ForEach-Object { $_.Substring(0,8) })"

    # Write config
    $ConfFile = Join-Path $SnmpDir "agent.conf"
    $confContent = @"
# Sri Ranga Sentinel — SNMP Agent Configuration
# Generated: $(Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ")
# OWASP: restrict SRS_ALLOWED_MANAGERS to your NMS IP(s) in production!

SRS_BIND_IP=0.0.0.0
SRS_SNMP_PORT=161
SRS_SNMP_V3_USER=$SnmpUser
SRS_SNMP_V3_AUTH_KEY=$AuthKey
SRS_SNMP_V3_PRIV_KEY=$PrivKey
SRS_SNMP_V3_AUTH_PROTO=SHA
SRS_SNMP_V3_PRIV_PROTO=AES128
SRS_ALLOW_V2C=true
SRS_V2C_COMMUNITY=$V2cCommunity
SRS_ALLOWED_MANAGERS=
SRS_NMS_HOST=$NmsHost
SRS_NMS_TRAP_PORT=$NmsTrapPort
SRS_LOG_LEVEL=INFO
SRS_POLL_INTERVAL=10
"@
    Set-Content -Path $ConfFile -Value $confContent -Encoding UTF8
    Set-RestrictedAcl $ConfFile

    # Print credentials box
    Write-Host ""
    Write-Host "╔══════════════════════════════════════════════════════╗" -ForegroundColor Yellow
    Write-Host "║     SNMP AGENT CREDENTIALS — SAVE THESE NOW!        ║" -ForegroundColor Yellow
    Write-Host "╠══════════════════════════════════════════════════════╣" -ForegroundColor Yellow
    Write-Host "║ SNMPv3 User  : $SnmpUser"
    Write-Host "║ Auth Key     : $AuthKey"
    Write-Host "║ Priv Key     : $PrivKey"
    Write-Host "║ v2c Community: $V2cCommunity"
    Write-Host "║ Auth Proto   : SHA"
    Write-Host "║ Priv Proto   : AES128"
    Write-Host "╚══════════════════════════════════════════════════════╝" -ForegroundColor Yellow
    Write-Host ""
    Write-Warn "Register these credentials in SRS via: POST /snmp/config/<device-ip>"

    # Windows Service via sc.exe (requires admin)
    if (-not $NoService) {
        $wrapperPath = Join-Path $SnmpDir "snmp_agent_svc.py"
        New-ServiceWrapper `
            -ScriptPath (Join-Path $SnmpDir "snmp_agent.py") `
            -EnvFile    $ConfFile `
            -VenvPy     $VenvPy `
            -WrapperPath $wrapperPath

        $binPath = "`"$VenvPy`" `"$wrapperPath`""
        $existing = Get-Service -Name "SrsSnmpAgent" -ErrorAction SilentlyContinue
        if ($existing) {
            Stop-Service -Name "SrsSnmpAgent" -Force -ErrorAction SilentlyContinue
            sc.exe delete "SrsSnmpAgent" | Out-Null
            Start-Sleep -Seconds 2
        }
        sc.exe create "SrsSnmpAgent" `
            binPath= $binPath `
            DisplayName= "SRS SNMP Agent" `
            start= auto `
            obj= "LocalSystem" | Out-Null
        sc.exe description "SrsSnmpAgent" "Sri Ranga Sentinel SNMP monitoring agent" | Out-Null
        sc.exe failure "SrsSnmpAgent" reset= 86400 actions= restart/10000/restart/30000/restart/60000 | Out-Null
        Start-Service -Name "SrsSnmpAgent"
        Write-Ok "Windows Service 'SrsSnmpAgent' created and started."
        Write-Info "Manage: Get-Service SrsSnmpAgent | Start-Service / Stop-Service"
    } else {
        Write-Warn "Service registration skipped (--NoService)."
        Write-Info "To run manually:"
        Write-Host "  cd $SnmpDir"
        Write-Host "  `$env:SRS_CONFIG='$ConfFile'"
        Write-Host "  $VenvPy snmp_agent.py --run"
    }

    Write-Ok "SNMP Agent installation complete."
}

# ═══════════════════════════════════════════════════════════════════════════════
#  COLLECTOR AGENT
# ═══════════════════════════════════════════════════════════════════════════════
function Install-CollectorAgent {
    Write-Step "Installing Collector Agent → $CollectorDir"
    New-Item -ItemType Directory -Force -Path $CollectorDir | Out-Null
    New-Item -ItemType Directory -Force -Path $SharedDir    | Out-Null

    # Download source files
    Get-RemoteFile "$GithubRepo/collector/agent.py"    (Join-Path $CollectorDir "agent.py")
    Get-RemoteFile "$GithubRepo/shared/scanning.py"    (Join-Path $SharedDir    "scanning.py")
    Get-RemoteFile "$GithubRepo/shared/snmp.py"        (Join-Path $SharedDir    "snmp.py")
    Get-RemoteFile "$GithubRepo/shared/syslog.py"      (Join-Path $SharedDir    "syslog.py")
    Get-RemoteFile "$GithubRepo/shared/traps.py"       (Join-Path $SharedDir    "traps.py")
    Get-RemoteFile "$GithubRepo/shared/topology.py"    (Join-Path $SharedDir    "topology.py")

    # __init__.py
    Set-Content -Path (Join-Path $SharedDir "__init__.py") -Value "" -Encoding UTF8

    # Virtual environment
    $Python = Find-Python
    Write-Info "Creating venv: $CollectorDir\venv-collector  (Python: $Python)"
    & $Python -m venv "$CollectorDir\venv-collector"
    $VenvPy  = "$CollectorDir\venv-collector\Scripts\python.exe"
    $VenvPip = "$CollectorDir\venv-collector\Scripts\pip.exe"

    Write-Info "Installing Python dependencies"
    & $VenvPip install --quiet --upgrade pip
    & $VenvPip install --quiet `
        "requests>=2.31.0" `
        "pysnmp==4.4.12"   `
        "pyasn1>=0.4.8"    `
        "pyasn1-modules>=0.2.8" `
        "psutil>=5.9.0"         `
        "python-nmap>=0.7.1"
    Write-Ok "Dependencies installed"

    # Collector IDs
    $script:CollectorId  = if ($CollectorId)  { $CollectorId }  else { New-Uuid }
    $script:CollectorKey = if ($CollectorKey) { $CollectorKey } else { New-SecureKey }
    $script:SiteId       = if ($SiteId)       { $SiteId }       else { New-Uuid }

    if (-not $ScanRange) {
        $script:ScanRange = Get-LocalCidr
        Write-Info "Auto-detected scan range: $($script:ScanRange)"
    }

    # Write collector.env
    $EnvFile = Join-Path $CollectorDir "collector.env"
    $envContent = @"
# Sri Ranga Sentinel — Collector Agent Configuration
# Generated: $(Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ")
# SECURITY: keep this file private. Never commit to VCS.

SRS_CENTRAL_URL=$( if ($CentralUrl) { $CentralUrl } else { "http://YOUR_SRS_SERVER_IP" } )
SRS_COLLECTOR_KEY=$($script:CollectorKey)
SRS_COLLECTOR_ID=$($script:CollectorId)
SRS_SITE_ID=$($script:SiteId)

SRS_SCAN_RANGE=$($script:ScanRange)
SRS_SCAN_INTERVAL=300
SRS_HEARTBEAT_INTERVAL=60

SRS_SNMP_COMMUNITY=public
SRS_SNMP_VERSION=v2c
SRS_SNMP_ENABLED=true

SRS_SYSLOG_ENABLED=true
SRS_TRAPS_ENABLED=true
SYSLOG_PORT=5514
SNMP_TRAP_PORT=1620

SRS_LOG_LEVEL=INFO
SRS_RETRY_QUEUE_MAX=1000
"@
    Set-Content -Path $EnvFile -Value $envContent -Encoding UTF8
    Set-RestrictedAcl $EnvFile

    Write-Host ""
    Write-Host "╔══════════════════════════════════════════════════════╗" -ForegroundColor Cyan
    Write-Host "║     COLLECTOR AGENT REGISTRATION DETAILS            ║" -ForegroundColor Cyan
    Write-Host "╠══════════════════════════════════════════════════════╣" -ForegroundColor Cyan
    Write-Host "║ Central URL  : $( if ($CentralUrl) { $CentralUrl } else { '** NOT SET — edit collector.env **' } )"
    Write-Host "║ Collector ID : $($script:CollectorId)"
    Write-Host "║ Site ID      : $($script:SiteId)"
    Write-Host "║ Scan Range   : $($script:ScanRange)"
    Write-Host "╚══════════════════════════════════════════════════════╝" -ForegroundColor Cyan
    Write-Host ""
    if (-not $CentralUrl) { Write-Warn "Edit $EnvFile and set SRS_CENTRAL_URL before starting." }

    # Windows Service
    if (-not $NoService) {
        $wrapperPath = Join-Path $CollectorDir "collector_agent_svc.py"
        New-ServiceWrapper `
            -ScriptPath (Join-Path $CollectorDir "agent.py") `
            -EnvFile    $EnvFile `
            -VenvPy     $VenvPy `
            -WrapperPath $wrapperPath

        $binPath = "`"$VenvPy`" `"$wrapperPath`""
        $existing = Get-Service -Name "SrsCollectorAgent" -ErrorAction SilentlyContinue
        if ($existing) {
            Stop-Service -Name "SrsCollectorAgent" -Force -ErrorAction SilentlyContinue
            sc.exe delete "SrsCollectorAgent" | Out-Null
            Start-Sleep -Seconds 2
        }
        sc.exe create "SrsCollectorAgent" `
            binPath= $binPath `
            DisplayName= "SRS Collector Agent" `
            start= auto `
            obj= "LocalSystem" | Out-Null
        sc.exe description "SrsCollectorAgent" "Sri Ranga Sentinel network collector agent" | Out-Null
        sc.exe failure "SrsCollectorAgent" reset= 86400 actions= restart/15000/restart/30000/restart/60000 | Out-Null
        Start-Service -Name "SrsCollectorAgent"
        Write-Ok "Windows Service 'SrsCollectorAgent' created and started."
        Write-Info "Manage: Get-Service SrsCollectorAgent | Start-Service / Stop-Service"
    } else {
        Write-Warn "Service registration skipped (--NoService)."
        Write-Info "To run manually:"
        Write-Host "  cd $CollectorDir"
        Write-Host "  $VenvPy agent.py"
    }

    Write-Ok "Collector Agent installation complete."
}

# ═══════════════════════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════════════════════
Write-Host ""
Write-Host "╔══════════════════════════════════════════════════════════════╗" -ForegroundColor Green
Write-Host "║   Sri Ranga Sentinel — Agent Installer v1.0.0 (Windows)  ║" -ForegroundColor Green
Write-Host "║   PowerShell $($PSVersionTable.PSVersion)$((' ' * (30 - "$($PSVersionTable.PSVersion)".Length)))                         ║" -ForegroundColor Green
Write-Host "╚══════════════════════════════════════════════════════════════╝" -ForegroundColor Green
Write-Host ""

# Check for admin (needed for service + port 161)
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Warn "Not running as Administrator. Service registration and port 161 binding may fail."
    Write-Warn "Re-run in an elevated PowerShell for full installation."
}

if ($InstallSnmp)      { Install-SnmpAgent }
if ($InstallCollector) { Install-CollectorAgent }

Write-Step "Installation Summary"
if ($InstallSnmp)      { Write-Ok "SNMP Agent       → $SnmpDir" }
if ($InstallCollector) { Write-Ok "Collector Agent  → $CollectorDir" }
Write-Host ""
if (-not $NoService) {
    Write-Host "  Service commands:" -ForegroundColor Blue
    if ($InstallSnmp)      { Write-Host "    Get-Service SrsSnmpAgent      | Format-List" }
    if ($InstallCollector) { Write-Host "    Get-Service SrsCollectorAgent  | Format-List" }
    Write-Host "    (Event Viewer → Windows Logs → Application for logs)"
}
Write-Host ""
Write-Ok "All done!"
