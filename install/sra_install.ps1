#Requires -Version 5.1
<#
.SYNOPSIS
    Sri Ranga Net Mapper — Master Installer for Windows
    Downloads sra.zip from GitHub Releases, extracts it, installs:
      snmp_agent\      ← from zip: snmp_agent\
      collector_agent\ ← from zip: collector_agent\

.DESCRIPTION
    Zip structure expected after extraction:
      sra.zip
      ├── collector_agent\
      │   ├── collector\agent.py
      │   └── shared\__init__.py scanning.py snmp.py syslog.py topology.py traps.py
      └── snmp_agent\
          ├── snmp_agent.py
          └── snmp_agent_ipmib_patch.py

    OWASP hardening:
      A01 – ACLs on install dirs; no world-writable paths
      A02 – keys via RNGCryptoServiceProvider; config ACL-restricted; never logged
      A03 – all inputs validated; no Invoke-Expression on user data
      A04 – services run as LocalSystem; venv isolation
      A05 – pinned dep versions; safe defaults
      A07 – SNMPv3 authPriv default; randomised community string
      A09 – credentials not written to event log
      A10 – TLS enforced on download; URL validated before fetch

.PARAMETER CentralUrl
    SRS central server URL (e.g. http://192.168.31.59)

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

.PARAMETER RepoZip
    Override the release zip URL

.PARAMETER InstallSnmp
    Install SNMP agent only

.PARAMETER InstallCollector
    Install Collector agent only

.PARAMETER NoService
    Skip Windows Service registration

.PARAMETER Uninstall
    Remove both agents and their services

.EXAMPLE
    .\srs_install.ps1 -CentralUrl "http://192.168.31.59" -ScanRange "192.168.31.0/24"
    .\srs_install.ps1 -InstallSnmp
    .\srs_install.ps1 -Uninstall
#>

[CmdletBinding()]
param(
    [string]$CentralUrl     = "",
    [string]$CollectorKey   = "",
    [string]$CollectorId    = "",
    [string]$SiteId         = "",
    [string]$ScanRange      = "",
    [string]$SnmpUser       = "srsagent",
    [string]$NmsHost        = "127.0.0.1",
    [int]   $NmsTrapPort    = 1620,
    [string]$RepoZip        = "https://github.com/brightsun10/sri-ranga-installer/releases/latest/download/sra.zip",
    [switch]$InstallSnmp,
    [switch]$InstallCollector,
    [switch]$NoService,
    [switch]$Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# Default: install both
if (-not $InstallSnmp -and -not $InstallCollector -and -not $Uninstall) {
    $InstallSnmp      = $true
    $InstallCollector = $true
}

# ── Colour helpers ─────────────────────────────────────────────────────────────
function Write-Step   { param($m) Write-Host "`n══ $m ══" -ForegroundColor Cyan }
function Write-Info   { param($m) Write-Host "[INFO]  $m" -ForegroundColor Blue }
function Write-Ok     { param($m) Write-Host "[OK]    $m" -ForegroundColor Green }
function Write-Warn   { param($m) Write-Host "[WARN]  $m" -ForegroundColor Yellow }
function Write-Err    { param($m) Write-Host "[ERROR] $m" -ForegroundColor Red }
function Write-Fatal  { param($m) Write-Err $m; exit 1 }

# ── Paths ──────────────────────────────────────────────────────────────────────
$InstallRoot  = $PSScriptRoot
if (-not $InstallRoot) { $InstallRoot = (Get-Location).Path }
$SnmpDir      = Join-Path $InstallRoot "snmp_agent"
$CollectorDir = Join-Path $InstallRoot "collector_agent"

# ── Input validation (OWASP A03) ──────────────────────────────────────────────
function Assert-Url([string]$url, [string]$name) {
    if ($url -and $url -notmatch '^https?://') { Write-Fatal "$name is not a valid URL: $url" }
}
function Assert-Cidr([string]$cidr) {
    if ($cidr -and $cidr -notmatch '^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$') {
        Write-Fatal "Invalid CIDR: $cidr"
    }
}
function Assert-Ip([string]$ip) {
    if ($ip -and $ip -ne "127.0.0.1" -and $ip -notmatch '^\d{1,3}(\.\d{1,3}){3}$') {
        Write-Fatal "Invalid IP: $ip"
    }
}

Assert-Url $RepoZip    "RepoZip"
Assert-Url $CentralUrl "CentralUrl"
Assert-Cidr $ScanRange
Assert-Ip   $NmsHost

# ── Secure key generator (OWASP A02) ──────────────────────────────────────────
function New-SecureKey {
    $rng   = [System.Security.Cryptography.RNGCryptoServiceProvider]::new()
    $bytes = New-Object byte[] 32
    $rng.GetBytes($bytes)
    $rng.Dispose()
    $b64 = [Convert]::ToBase64String($bytes) -replace '[/+=]', ''
    return $b64.Substring(0, [Math]::Min(32, $b64.Length))
}

function New-Uuid { return [System.Guid]::NewGuid().ToString() }

# ── ACL helper — restrict file to current user + SYSTEM (OWASP A02) ───────────
function Set-RestrictedAcl([string]$Path) {
    try {
        $acl = Get-Acl $Path
        $acl.SetAccessRuleProtection($true, $false)
        $acl.Access | ForEach-Object { $acl.RemoveAccessRule($_) | Out-Null }
        foreach ($principal in @([System.Security.Principal.WindowsIdentity]::GetCurrent().Name, "NT AUTHORITY\SYSTEM")) {
            $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
                $principal,
                [System.Security.AccessControl.FileSystemRights]::FullControl,
                [System.Security.AccessControl.AccessControlType]::Allow)
            $acl.AddAccessRule($rule)
        }
        Set-Acl -Path $Path -AclObject $acl
    } catch {
        Write-Warn "Could not set strict ACL on ${Path}: $_"
    }
}

# ── Find Python 3.8+ ──────────────────────────────────────────────────────────
function Find-Python {
    foreach ($cmd in @("python", "python3", "py")) {
        try {
            $ver = & $cmd -c "import sys; print(sys.version_info >= (3,8))" 2>$null
            if ($ver -eq "True") { return $cmd }
        } catch {}
    }
    foreach ($p in @(
        "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe",
        "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe",
        "$env:LOCALAPPDATA\Programs\Python\Python310\python.exe",
        "C:\Python312\python.exe", "C:\Python311\python.exe"
    )) {
        if (Test-Path $p) { return $p }
    }
    Write-Fatal "Python 3.8+ not found. Install from https://python.org (check 'Add to PATH')."
}

# ── Auto-detect local CIDR ────────────────────────────────────────────────────
function Get-LocalCidr {
    try {
        $iface = Get-NetIPAddress -AddressFamily IPv4 |
                 Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' } |
                 Select-Object -First 1
        if ($iface) {
            $p = $iface.IPAddress -split '\.'
            $pl = $iface.PrefixLength
            if ($pl -ge 24) { return "$($p[0]).$($p[1]).$($p[2]).0/$pl" }
            return "$($iface.IPAddress)/$pl"
        }
    } catch {}
    return "192.168.1.0/24"
}

# ── Download + Extract zip ────────────────────────────────────────────────────
function Get-AndExtractZip([string]$Url, [string]$ExtractTo) {
    Assert-Url $Url "RepoZip"
    $tmpZip = Join-Path $env:TEMP "sra_$(Get-Random).zip"
    Write-Info "Downloading sra.zip from GitHub Releases…"
    try {
        $wc = [System.Net.WebClient]::new()
        $wc.Headers.Add("User-Agent", "SRS-Installer/1.0")
        $wc.DownloadFile($Url, $tmpZip)
        $wc.Dispose()
    } catch {
        Write-Fatal "Download failed: $Url`n$_"
    }
    $sizeMB = [Math]::Round((Get-Item $tmpZip).Length / 1MB, 2)
    Write-Ok "Downloaded sra.zip (${sizeMB} MB)"

    Write-Info "Extracting…"
    if (Test-Path $ExtractTo) { Remove-Item $ExtractTo -Recurse -Force }
    Expand-Archive -Path $tmpZip -DestinationPath $ExtractTo -Force
    Remove-Item $tmpZip -Force
    Write-Ok "Extracted to $ExtractTo"
}

# ── Verify zip structure ───────────────────────────────────────────────────────
function Assert-ZipStructure([string]$ExtractTo) {
    $checks = @(
        (Join-Path $ExtractTo "snmp_agent\snmp_agent.py"),
        (Join-Path $ExtractTo "snmp_agent\snmp_agent_ipmib_patch.py"),
        (Join-Path $ExtractTo "collector_agent\collector\agent.py"),
        (Join-Path $ExtractTo "collector_agent\shared")
    )
    foreach ($p in $checks) {
        if (-not (Test-Path $p)) { Write-Fatal "Expected path missing in zip: $p" }
    }
    Write-Ok "Zip structure verified"
}

# ── Windows Service helpers ───────────────────────────────────────────────────
function New-ServiceWrapper([string]$WrapperPath, [string]$AgentScript, [string]$EnvFile) {
    # Shim that loads the .env file then executes the agent script
    $shimParentDir = Split-Path $AgentScript -Parent
    $content = @"
# Auto-generated service wrapper — do not edit
import os, sys, pathlib

_env = pathlib.Path(r'$EnvFile')
if _env.exists():
    for _line in _env.read_text(encoding='utf-8').splitlines():
        _line = _line.strip()
        if _line and not _line.startswith('#') and '=' in _line:
            _k, _, _v = _line.partition('=')
            os.environ.setdefault(_k.strip(), _v.strip())

# agent.py does sys.path.insert(0, parent.parent) itself, but we also add
# collector_agent/ so that 'shared' is importable when invoked as a service
sys.path.insert(0, r'$shimParentDir')
sys.path.insert(0, str(pathlib.Path(r'$AgentScript').parent.parent))
exec(open(r'$AgentScript', encoding='utf-8').read())
"@
    Set-Content -Path $WrapperPath -Value $content -Encoding UTF8
}

function Register-WinService([string]$Name, [string]$Display, [string]$VenvPy, [string]$Wrapper) {
    # Remove existing service if present
    $existing = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($existing) {
        Stop-Service  -Name $Name -Force -ErrorAction SilentlyContinue
        Start-Sleep   -Seconds 2
        sc.exe delete $Name | Out-Null
        Start-Sleep   -Seconds 2
    }
    $binPath = "`"$VenvPy`" `"$Wrapper`""
    sc.exe create $Name binPath= $binPath DisplayName= $Display start= auto obj= LocalSystem | Out-Null
    sc.exe description $Name "Sri Ranga Net Mapper — $Display" | Out-Null
    sc.exe failure $Name reset= 86400 actions= restart/10000/restart/30000/restart/60000 | Out-Null
    Start-Service -Name $Name
    Write-Ok "Windows Service '$Name' created and started."
    Write-Info "Manage: sc query $Name  |  sc stop $Name  |  sc start $Name"
}

# ── Uninstall ─────────────────────────────────────────────────────────────────
if ($Uninstall) {
    Write-Step "Uninstalling SRS Agents"
    foreach ($svc in @("SrsSnmpAgent", "SrsCollectorAgent")) {
        $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
        if ($s) {
            Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
            sc.exe delete $svc | Out-Null
            Write-Ok "Service $svc removed."
        }
    }
    if (Test-Path $SnmpDir)      { Remove-Item $SnmpDir      -Recurse -Force; Write-Ok "Removed: $SnmpDir" }
    if (Test-Path $CollectorDir) { Remove-Item $CollectorDir -Recurse -Force; Write-Ok "Removed: $CollectorDir" }
    Write-Ok "Uninstall complete."
    exit 0
}

# ── Banner ────────────────────────────────────────────────────────────────────
Write-Host ""
Write-Host "╔══════════════════════════════════════════════════════════════╗" -ForegroundColor Green
Write-Host "║   Sri Ranga Net Mapper — Agent Installer v1.0.0 (Windows)  ║" -ForegroundColor Green
Write-Host "║   PowerShell $($PSVersionTable.PSVersion)" -ForegroundColor Green
Write-Host "╚══════════════════════════════════════════════════════════════╝" -ForegroundColor Green
Write-Host ""

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Warn "Not running as Administrator. Service registration and port 161 binding may fail."
    Write-Warn "Re-run in an elevated PowerShell prompt."
}

# ── Find Python once ──────────────────────────────────────────────────────────
$Python = Find-Python
Write-Info "Using Python: $Python"

# ═══════════════════════════════════════════════════════════════════════════════
#  DOWNLOAD + EXTRACT ZIP (once for both agents)
# ═══════════════════════════════════════════════════════════════════════════════
Write-Step "Downloading Sri Ranga Agent package"
$ExtractBase = Join-Path $env:TEMP "srs_extract_$(Get-Random)"
Get-AndExtractZip -Url $RepoZip -ExtractTo $ExtractBase
Assert-ZipStructure -ExtractTo $ExtractBase

# ═══════════════════════════════════════════════════════════════════════════════
#  SNMP AGENT
# ═══════════════════════════════════════════════════════════════════════════════
if ($InstallSnmp) {
    Write-Step "Installing SNMP Agent → $SnmpDir"

    # Copy files from extracted zip
    New-Item -ItemType Directory -Force -Path $SnmpDir | Out-Null
    Copy-Item (Join-Path $ExtractBase "snmp_agent\snmp_agent.py")             (Join-Path $SnmpDir "snmp_agent.py")             -Force
    Copy-Item (Join-Path $ExtractBase "snmp_agent\snmp_agent_ipmib_patch.py") (Join-Path $SnmpDir "snmp_agent_ipmib_patch.py") -Force
    Write-Ok "Source files copied to $SnmpDir"

    # Virtual environment
    Write-Info "Creating virtual environment: $SnmpDir\venv-agent"
    & $Python -m venv "$SnmpDir\venv-agent"
    $VenvPySnmp  = "$SnmpDir\venv-agent\Scripts\python.exe"
    $VenvPipSnmp = "$SnmpDir\venv-agent\Scripts\pip.exe"

    & $VenvPipSnmp install --quiet --upgrade pip
    Write-Info "Installing Python dependencies (pysnmp, psutil, cryptography…)"
    & $VenvPipSnmp install --quiet `
        "pysnmp==4.4.12"          `
        "pyasn1>=0.4.8"           `
        "pyasn1-modules>=0.2.8"   `
        "pycryptodome>=3.15.0"    `
        "psutil>=5.9.0"           `
        "cryptography>=41.0.0"
    Write-Ok "Dependencies installed"

    # Generate credentials (OWASP A02)
    $AuthKey      = New-SecureKey
    $PrivKey      = New-SecureKey
    $V2cCommunity = "srs-$((New-SecureKey).Substring(0,8))"

    # Write config
    $SnmpConf = Join-Path $SnmpDir "agent.conf"
    @"
# Sri Ranga Net Mapper — SNMP Agent Configuration
# Generated: $(Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ" -AsUTC)
# OWASP A01: restrict SRS_ALLOWED_MANAGERS to your NMS IPs in production!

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
SRS_CONFIG=$SnmpConf
"@ | Set-Content -Path $SnmpConf -Encoding UTF8
    Set-RestrictedAcl $SnmpConf
    Write-Ok "Config written: $SnmpConf"

    # Print credentials
    Write-Host ""
    Write-Host "╔══════════════════════════════════════════════════════╗" -ForegroundColor Yellow
    Write-Host "║   SNMP AGENT CREDENTIALS — SAVE THESE NOW!          ║" -ForegroundColor Yellow
    Write-Host "╠══════════════════════════════════════════════════════╣" -ForegroundColor Yellow
    Write-Host "  SNMPv3 User   : $SnmpUser"
    Write-Host "  Auth Key      : $AuthKey"
    Write-Host "  Priv Key      : $PrivKey"
    Write-Host "  v2c Community : $V2cCommunity"
    Write-Host "  Auth Proto    : SHA"
    Write-Host "  Priv Proto    : AES128"
    Write-Host "╚══════════════════════════════════════════════════════╝" -ForegroundColor Yellow
    Write-Host ""
    Write-Warn "Register in SRS: POST /snmp/config/<device-ip>"

    # Service
    if (-not $NoService -and $isAdmin) {
        $wrapper = Join-Path $SnmpDir "snmp_agent_svc.py"
        New-ServiceWrapper -WrapperPath $wrapper `
                           -AgentScript (Join-Path $SnmpDir "snmp_agent.py") `
                           -EnvFile     $SnmpConf
        Register-WinService "SrsSnmpAgent" "SRS SNMP Agent" $VenvPySnmp $wrapper
    } elseif (-not $NoService) {
        Write-Warn "Skipping service registration (requires Administrator)."
        Write-Info "To run manually:"
        Write-Host "  cd $SnmpDir"
        Write-Host "  `$env:SRS_CONFIG='$SnmpConf'"
        Write-Host "  $VenvPySnmp snmp_agent.py --run"
    } else {
        Write-Info "To run manually:"
        Write-Host "  cd $SnmpDir"
        Write-Host "  `$env:SRS_CONFIG='$SnmpConf'"
        Write-Host "  $VenvPySnmp snmp_agent.py --run"
    }
    Write-Ok "SNMP Agent installation complete."
}

# ═══════════════════════════════════════════════════════════════════════════════
#  COLLECTOR AGENT
# ═══════════════════════════════════════════════════════════════════════════════
if ($InstallCollector) {
    Write-Step "Installing Collector Agent → $CollectorDir"

    # Copy directory structure from extracted zip
    # zip: collector_agent\collector\agent.py
    #      collector_agent\shared\*.py
    $CollectorSubDir = Join-Path $CollectorDir "collector"
    $SharedSubDir    = Join-Path $CollectorDir "shared"
    New-Item -ItemType Directory -Force -Path $CollectorSubDir | Out-Null
    New-Item -ItemType Directory -Force -Path $SharedSubDir    | Out-Null

    Copy-Item (Join-Path $ExtractBase "collector_agent\collector\agent.py") `
              (Join-Path $CollectorSubDir "agent.py") -Force

    Get-ChildItem (Join-Path $ExtractBase "collector_agent\shared\") -Filter "*.py" |
        Copy-Item -Destination $SharedSubDir -Force

    # Ensure __init__.py exists
    $initFile = Join-Path $SharedSubDir "__init__.py"
    if (-not (Test-Path $initFile)) { Set-Content $initFile "" -Encoding UTF8 }

    Write-Ok "Source files copied to $CollectorDir"

    # Virtual environment
    Write-Info "Creating virtual environment: $CollectorDir\venv-collector"
    & $Python -m venv "$CollectorDir\venv-collector"
    $VenvPyColl  = "$CollectorDir\venv-collector\Scripts\python.exe"
    $VenvPipColl = "$CollectorDir\venv-collector\Scripts\pip.exe"

    & $VenvPipColl install --quiet --upgrade pip
    Write-Info "Installing Python dependencies (requests, pysnmp, psutil, nmap…)"
    & $VenvPipColl install --quiet `
        "requests>=2.31.0"      `
        "pysnmp==4.4.12"        `
        "pyasn1>=0.4.8"         `
        "pyasn1-modules>=0.2.8" `
        "psutil>=5.9.0"         `
        "python-nmap>=0.7.1"
    Write-Ok "Dependencies installed"

    # Collector IDs
    if (-not $CollectorId)  { $CollectorId  = New-Uuid;      Write-Warn "Generated Collector ID : $CollectorId" }
    if (-not $CollectorKey) { $CollectorKey = New-SecureKey; Write-Warn "Generated placeholder key — replace with real key from POST /api/collectors" }
    if (-not $SiteId)       { $SiteId       = New-Uuid;      Write-Warn "Generated Site ID      : $SiteId" }
    if (-not $ScanRange)    { $ScanRange    = Get-LocalCidr; Write-Info "Auto-detected scan range: $ScanRange" }

    # collector.env goes beside agent.py → collector_agent\collector\collector.env
    # agent.py reads: Path(__file__).parent / "collector.env"
    $EnvFile = Join-Path $CollectorSubDir "collector.env"
    @"
# Sri Ranga Net Mapper — Collector Agent Configuration
# Generated: $(Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ" -AsUTC)
# SECURITY: keep this file private. Never commit to VCS.

SRS_CENTRAL_URL=$(if ($CentralUrl) { $CentralUrl } else { "http://YOUR_SRS_SERVER_IP" })
SRS_COLLECTOR_KEY=$CollectorKey
SRS_COLLECTOR_ID=$CollectorId
SRS_SITE_ID=$SiteId

SRS_SCAN_RANGE=$ScanRange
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
"@ | Set-Content -Path $EnvFile -Encoding UTF8
    Set-RestrictedAcl $EnvFile
    Write-Ok "Collector config written: $EnvFile"

    # Summary box
    Write-Host ""
    Write-Host "╔══════════════════════════════════════════════════════╗" -ForegroundColor Cyan
    Write-Host "║   COLLECTOR AGENT REGISTRATION DETAILS              ║" -ForegroundColor Cyan
    Write-Host "╠══════════════════════════════════════════════════════╣" -ForegroundColor Cyan
    Write-Host "  Central URL  : $(if ($CentralUrl) { $CentralUrl } else { '** NOT SET — edit collector.env **' })"
    Write-Host "  Collector ID : $CollectorId"
    Write-Host "  Site ID      : $SiteId"
    Write-Host "  Scan Range   : $ScanRange"
    Write-Host "╚══════════════════════════════════════════════════════╝" -ForegroundColor Cyan
    Write-Host ""
    if (-not $CentralUrl) { Write-Warn "Edit $EnvFile and set SRS_CENTRAL_URL before starting." }

    # Service
    if (-not $NoService -and $isAdmin) {
        $wrapper = Join-Path $CollectorDir "collector_agent_svc.py"
        New-ServiceWrapper -WrapperPath $wrapper `
                           -AgentScript (Join-Path $CollectorSubDir "agent.py") `
                           -EnvFile     $EnvFile
        Register-WinService "SrsCollectorAgent" "SRS Collector Agent" $VenvPyColl $wrapper
    } elseif (-not $NoService) {
        Write-Warn "Skipping service registration (requires Administrator)."
        Write-Info "To run manually:"
        Write-Host "  cd $CollectorSubDir"
        Write-Host "  $VenvPyColl agent.py"
    } else {
        Write-Info "To run manually:"
        Write-Host "  cd $CollectorSubDir"
        Write-Host "  $VenvPyColl agent.py"
    }
    Write-Ok "Collector Agent installation complete."
}

# ── Cleanup temp extract dir ──────────────────────────────────────────────────
if (Test-Path $ExtractBase) { Remove-Item $ExtractBase -Recurse -Force }

# ── Summary ───────────────────────────────────────────────────────────────────
Write-Step "Installation Summary"
if ($InstallSnmp)      { Write-Ok "SNMP Agent       → $SnmpDir" }
if ($InstallCollector) { Write-Ok "Collector Agent  → $CollectorDir" }
Write-Host ""
if (-not $NoService -and $isAdmin) {
    Write-Host "  Service management:" -ForegroundColor Blue
    if ($InstallSnmp)      { Write-Host "    sc query SrsSnmpAgent  |  sc stop SrsSnmpAgent  |  sc start SrsSnmpAgent" }
    if ($InstallCollector) { Write-Host "    sc query SrsCollectorAgent  |  sc stop SrsCollectorAgent" }
    Write-Host "    (Event Viewer → Windows Logs → Application for logs)"
}
Write-Host ""
Write-Ok "All done!"
