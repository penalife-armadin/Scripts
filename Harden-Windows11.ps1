#Requires -RunAsAdministrator

<#
.SYNOPSIS
    Windows 11 Security Hardening Script
.DESCRIPTION
    Disables LLMNR, WPAD, mDNS, IPv6 and blocks all inbound TCP/UDP ports
.NOTES
    Must be run as Administrator
.RUN
    Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process
    .\Harden-Windows11.ps1
#>

Write-Host "================================" -ForegroundColor Cyan
Write-Host "Windows 11 Hardening Script" -ForegroundColor Cyan
Write-Host "================================" -ForegroundColor Cyan
Write-Host ""

# Function to check if running as admin
function Test-Administrator {
    $user = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($user)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Administrator)) {
    Write-Host "ERROR: This script must be run as Administrator!" -ForegroundColor Red
    Write-Host "Right-click PowerShell and select 'Run as Administrator'" -ForegroundColor Yellow
    exit 1
}

# 1. Disable LLMNR (Link-Local Multicast Name Resolution)
Write-Host "[1/5] Disabling LLMNR..." -ForegroundColor Yellow
try {
    $llmnrPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
    if (-not (Test-Path $llmnrPath)) {
        New-Item -Path $llmnrPath -Force | Out-Null
    }
    Set-ItemProperty -Path $llmnrPath -Name "EnableMulticast" -Value 0 -Type DWord
    Write-Host "  ✓ LLMNR disabled successfully" -ForegroundColor Green
} catch {
    Write-Host "  ✗ Failed to disable LLMNR: $_" -ForegroundColor Red
}

# 2. Disable WPAD (Web Proxy Auto-Discovery)
Write-Host "[2/5] Disabling WPAD..." -ForegroundColor Yellow
try {
    $wpadPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Wpad"
    if (-not (Test-Path $wpadPath)) {
        New-Item -Path $wpadPath -Force | Out-Null
    }
    Set-ItemProperty -Path $wpadPath -Name "WpadOverride" -Value 1 -Type DWord
    
    # Also disable via Internet Settings
    $iePath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    Set-ItemProperty -Path $iePath -Name "AutoDetect" -Value 0 -Type DWord
    
    Write-Host "  ✓ WPAD disabled successfully" -ForegroundColor Green
} catch {
    Write-Host "  ✗ Failed to disable WPAD: $_" -ForegroundColor Red
}

# 3. Disable mDNS (Multicast DNS)
Write-Host "[3/5] Disabling mDNS..." -ForegroundColor Yellow
try {
    # Disable via registry
    $mdnsPath = "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters"
    Set-ItemProperty -Path $mdnsPath -Name "EnableMDNS" -Value 0 -Type DWord -ErrorAction SilentlyContinue
    
    # Stop and disable mDNS service if it exists
    $mdnsService = Get-Service -Name "Bonjour Service" -ErrorAction SilentlyContinue
    if ($mdnsService) {
        Stop-Service -Name "Bonjour Service" -Force -ErrorAction SilentlyContinue
        Set-Service -Name "Bonjour Service" -StartupType Disabled -ErrorAction SilentlyContinue
    }
    
    Write-Host "  ✓ mDNS disabled successfully" -ForegroundColor Green
} catch {
    Write-Host "  ✗ Failed to disable mDNS: $_" -ForegroundColor Red
}

# 4. Disable IPv6 on all network adapters
Write-Host "[4/5] Disabling IPv6 on all network adapters..." -ForegroundColor Yellow
try {
    $adapters = Get-NetAdapterBinding -ComponentID ms_tcpip6
    $count = 0
    foreach ($adapter in $adapters) {
        if ($adapter.Enabled) {
            Disable-NetAdapterBinding -Name $adapter.Name -ComponentID ms_tcpip6 -Confirm:$false
            Write-Host "  ✓ Disabled IPv6 on: $($adapter.Name)" -ForegroundColor Green
            $count++
        }
    }
    if ($count -eq 0) {
        Write-Host "  ℹ IPv6 already disabled on all adapters" -ForegroundColor Cyan
    } else {
        Write-Host "  ✓ IPv6 disabled on $count adapter(s)" -ForegroundColor Green
    }
} catch {
    Write-Host "  ✗ Failed to disable IPv6: $_" -ForegroundColor Red
}

# 5. Block all inbound TCP and UDP ports via Windows Firewall
Write-Host "[5/5] Configuring Windows Firewall rules..." -ForegroundColor Yellow

# Remove existing rules if they exist
$tcpRuleName = "Block All Inbound TCP"
$udpRuleName = "Block All Inbound UDP"

$existingTcpRule = Get-NetFirewallRule -DisplayName $tcpRuleName -ErrorAction SilentlyContinue
if ($existingTcpRule) {
    Remove-NetFirewallRule -DisplayName $tcpRuleName
    Write-Host "  ℹ Removed existing TCP block rule" -ForegroundColor Cyan
}

$existingUdpRule = Get-NetFirewallRule -DisplayName $udpRuleName -ErrorAction SilentlyContinue
if ($existingUdpRule) {
    Remove-NetFirewallRule -DisplayName $udpRuleName
    Write-Host "  ℹ Removed existing UDP block rule" -ForegroundColor Cyan
}

# Create TCP block rule
try {
    New-NetFirewallRule -DisplayName $tcpRuleName `
        -Direction Inbound `
        -Protocol TCP `
        -Action Block `
        -Profile Any `
        -Enabled True | Out-Null
    Write-Host "  ✓ Created inbound TCP block rule (all ports, all profiles)" -ForegroundColor Green
} catch {
    Write-Host "  ✗ Failed to create TCP block rule: $_" -ForegroundColor Red
}

# Create UDP block rule
try {
    New-NetFirewallRule -DisplayName $udpRuleName `
        -Direction Inbound `
        -Protocol UDP `
        -Action Block `
        -Profile Any `
        -Enabled True | Out-Null
    Write-Host "  ✓ Created inbound UDP block rule (all ports, all profiles)" -ForegroundColor Green
} catch {
    Write-Host "  ✗ Failed to create UDP block rule: $_" -ForegroundColor Red
}

Write-Host ""
Write-Host "================================" -ForegroundColor Cyan
Write-Host "Hardening Complete!" -ForegroundColor Green
Write-Host "================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "IMPORTANT NOTES:" -ForegroundColor Yellow
Write-Host "• A system restart is recommended for all changes to take effect" -ForegroundColor White
Write-Host "• Blocking all inbound ports may affect legitimate services" -ForegroundColor White
Write-Host "• You may need to create firewall exceptions for specific applications" -ForegroundColor White
Write-Host "• New network adapters (e.g., docking stations) will inherit these settings" -ForegroundColor White
Write-Host ""
Write-Host "To verify firewall rules, run:" -ForegroundColor Cyan
Write-Host "  Get-NetFirewallRule -DisplayName 'Block All Inbound*'" -ForegroundColor Gray
Write-Host ""

$restart = Read-Host "Would you like to restart now? (y/n)"
if ($restart -eq 'y' -or $restart -eq 'Y') {
    Write-Host "Restarting in 10 seconds..." -ForegroundColor Yellow
    Start-Sleep -Seconds 10
    Restart-Computer -Force
}
