<#
.SYNOPSIS
    Comprehensive Windows System Audit & Optimization Dashboard Generator
.DESCRIPTION
    Collects hardware specs, storage usage, reclaimable space, installed software,
    startup items, security vulnerabilities/fixes, hardware upgrade opportunities,
    and performance insights, then outputs a self-contained interactive HTML report.
.PARAMETER ExportCsv
    Optionally exports raw data tables to CSV files for Excel pivot tables.
#>
param(
    [switch]$ExportCsv,
    [switch]$Cleanup,
    [switch]$KeepHistory,
    [switch]$Serve,
    [switch]$FindDuplicates,
    [int]$Port = 8765,
    [string]$OutputDir = "$env:USERPROFILE\Desktop\SystemAudit"
)

$ErrorActionPreference = 'SilentlyContinue'
if (-not (Test-Path $OutputDir)) { New-Item -Path $OutputDir -ItemType Directory -Force | Out-Null }

Write-Host "Collecting system telemetry..." -ForegroundColor Cyan

# Helper: Get folder size safely in MB
function Get-FolderSizeMB {
    param([string]$Path)
    if (-not (Test-Path $Path)) { return 0 }
    $bytes = (Get-ChildItem -Path $Path -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
    if ($null -eq $bytes) { return 0 }
    return [math]::Round($bytes / 1MB, 1)
}

# -- 1. OS & HARDWARE ----------------------------------------------------------
$os   = Get-CimInstance Win32_OperatingSystem
$cs   = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS
$cpu  = Get-CimInstance Win32_Processor | Select-Object -First 1
$gpus = @(Get-CimInstance Win32_VideoController | ForEach-Object {
    [PSCustomObject]@{
        Name    = $_.Name
        Driver  = $_.DriverVersion
        VRAM_GB = if ($_.AdapterRAM) { [math]::Round($_.AdapterRAM / 1GB, 1) } else { "Shared" }
    }
})
$ramSticks = @(Get-CimInstance Win32_PhysicalMemory | ForEach-Object {
    [PSCustomObject]@{
        Slot     = $_.DeviceLocator
        SizeGB   = [math]::Round($_.Capacity / 1GB, 1)
        SpeedMHz = $_.Speed
        Maker    = $_.Manufacturer
    }
})
$memArray = Get-CimInstance Win32_PhysicalMemoryArray | Where-Object { $_.Use -eq 3 } | Select-Object -First 1
$totalRamSlots = if ($memArray -and $memArray.MemoryDevices) { [int]$memArray.MemoryDevices } else { $ramSticks.Count }
$maxRamGB = 0
if ($memArray) {
    if ($memArray.MaxCapacityEx -and $memArray.MaxCapacityEx -gt 0) {
        $maxRamGB = [math]::Round($memArray.MaxCapacityEx / 1MB, 0)
    } elseif ($memArray.MaxCapacity -and $memArray.MaxCapacity -gt 0) {
        $maxRamGB = [math]::Round($memArray.MaxCapacity / 1MB, 0)
    }
}

$totalRamGB = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
$freeRamGB  = [math]::Round($os.FreePhysicalMemory / 1MB, 1)
$usedRamGB  = [math]::Round($totalRamGB - $freeRamGB, 1)
$ramPct     = [math]::Round(($usedRamGB / $totalRamGB) * 100, 1)
$uptime     = (Get-Date) - $os.LastBootUpTime
$uptimeDays = [math]::Round($uptime.TotalDays, 1)

$biosDate = $null
if ($bios.ReleaseDate) { $biosDate = $bios.ReleaseDate }
$biosAgeDays = if ($biosDate) { [math]::Round(((Get-Date) - $biosDate).TotalDays, 0) } else { 0 }

# Physical Disks + SMART / NVMe Reliability Counters (requires Admin)
$physicalDisks = @(Get-PhysicalDisk -ErrorAction SilentlyContinue | ForEach-Object {
    $smart = $_ | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
    [PSCustomObject]@{
        Name              = $_.FriendlyName
        MediaType         = [string]$_.MediaType
        BusType           = [string]$_.BusType
        Health            = [string]$_.HealthStatus
        SizeGB            = [math]::Round($_.Size / 1GB, 1)
        TempC             = if ($smart -and $null -ne $smart.Temperature -and $smart.Temperature -ge 10) { [int]$smart.Temperature } else { $null }
        WearPct           = if ($smart -and $null -ne $smart.Wear) { [int]$smart.Wear } else { $null }
        PowerOnHours      = if ($smart -and $null -ne $smart.PowerOnHours) { [int]$smart.PowerOnHours } else { $null }
        ReadErrors        = if ($smart -and $null -ne $smart.ReadErrorsUncorrected) { [int64]$smart.ReadErrorsUncorrected } else { $null }
        WriteErrors       = if ($smart -and $null -ne $smart.WriteErrorsUncorrected) { [int64]$smart.WriteErrorsUncorrected } else { $null }
    }
})

# Battery Health (via native powercfg XML report)
$batteryInfo = $null
$batXmlPath = Join-Path $env:TEMP "sysaudit_battery.xml"
$null = powercfg /batteryreport /xml /output $batXmlPath 2>$null
if (Test-Path $batXmlPath) {
    try {
        [xml]$batXml = Get-Content $batXmlPath -Raw
        $bat = $batXml.BatteryReport.Batteries.Battery | Select-Object -First 1
        if ($bat) {
            $designCap = [int]$bat.DesignCapacity
            $fullCap   = [int]$bat.FullChargeCapacity
            $healthPct = if ($designCap -gt 0) { [math]::Round(($fullCap / $designCap) * 100, 1) } else { $null }
            $wearPct   = if ($null -ne $healthPct) { [math]::Round(100 - $healthPct, 1) } else { $null }
            $cycles    = if ($bat.CycleCount -and [int]$bat.CycleCount -gt 0) { [int]$bat.CycleCount } else { $null }
            $batteryInfo = [PSCustomObject]@{
                Name        = "$($bat.Manufacturer) $($bat.Id)".Trim()
                Chemistry   = [string]$bat.Chemistry
                Design_mWh  = $designCap
                Full_mWh    = $fullCap
                HealthPct   = $healthPct
                WearPct     = $wearPct
                CycleCount  = $cycles
            }
        }
    } catch {}
    Remove-Item $batXmlPath -Force -ErrorAction SilentlyContinue
}

# Power Plan
$activePlan = (powercfg /getactivescheme) -replace '.*?\((.+)\).*', '$1'

# Top Running Processes (RAM & CPU)
$allProcs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -notin @('Idle', 'System') })

$topRamProcs = @($allProcs |
    Sort-Object WorkingSet64 -Descending |
    Select-Object -First 10 |
    ForEach-Object {
        [PSCustomObject]@{
            Name  = $_.ProcessName
            PID   = $_.Id
            RAMMB = [math]::Round($_.WorkingSet64 / 1MB, 1)
            CPUSec = if ($null -ne $_.CPU) { [math]::Round($_.CPU, 1) } else { 0 }
            Path  = if ($_.Path) { $_.Path } else { "System / Protected" }
        }
    })

$topCpuProcs = @($allProcs |
    Where-Object { $null -ne $_.CPU } |
    Sort-Object CPU -Descending |
    Select-Object -First 10 |
    ForEach-Object {
        [PSCustomObject]@{
            Name   = $_.ProcessName
            PID    = $_.Id
            CPUSec = [math]::Round($_.CPU, 1)
            RAMMB  = [math]::Round($_.WorkingSet64 / 1MB, 1)
            Path   = if ($_.Path) { $_.Path } else { "System / Protected" }
        }
    })

# -- 2. STORAGE & RECLAIMABLE SPACE --------------------------------------------
Write-Host "Scanning drives and reclaimable space..." -ForegroundColor Cyan

$drives = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
    $sizeGB = [math]::Round($_.Size / 1GB, 1)
    $freeGB = [math]::Round($_.FreeSpace / 1GB, 1)
    $usedGB = [math]::Round($sizeGB - $freeGB, 1)
    $pct    = if ($sizeGB -gt 0) { [math]::Round(($usedGB / $sizeGB) * 100, 1) } else { 0 }
    [PSCustomObject]@{
        Drive   = $_.DeviceID
        Label   = $_.VolumeName
        SizeGB  = $sizeGB
        UsedGB  = $usedGB
        FreeGB  = $freeGB
        UsedPct = $pct
    }
})

# Reclaimable locations
$userTempMB    = Get-FolderSizeMB $env:TEMP
$winTempMB     = Get-FolderSizeMB "C:\Windows\Temp"
$wuCacheMB     = Get-FolderSizeMB "C:\Windows\SoftwareDistribution\Download"
$deliveryOptMB = Get-FolderSizeMB "C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache"

# Recycle Bin
$recycleBytes = 0
try {
    $shell = New-Object -ComObject Shell.Application
    $bin = $shell.Namespace(0xA)
    foreach ($item in $bin.Items()) { $recycleBytes += $item.Size }
} catch {}
$recycleMB = [math]::Round($recycleBytes / 1MB, 1)

# Stale Downloads (>90 days)
$cutoff = (Get-Date).AddDays(-90)
$staleDownloads = @(Get-ChildItem -Path "$env:USERPROFILE\Downloads" -File -Recurse -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTime -lt $cutoff })
$staleDownloadsMB = [math]::Round((($staleDownloads | Measure-Object Length -Sum).Sum) / 1MB, 1)
$staleDownloadsCount = $staleDownloads.Count

# Top User Profile Folders
$profileFolders = @(@("Downloads","Desktop","Documents","Pictures","Videos","Music") | ForEach-Object {
    $p = Join-Path $env:USERPROFILE $_
    [PSCustomObject]@{
        Folder = $_
        Path   = $p
        SizeGB = [math]::Round((Get-FolderSizeMB $p) / 1024, 2)
    }
} | Sort-Object SizeGB -Descending)

# Top 20 Largest Individual Files in User Profile Folders
$scanRoots = @("Downloads","Desktop","Documents","Pictures","Videos","Music") |
    ForEach-Object { Join-Path $env:USERPROFILE $_ } |
    Where-Object { Test-Path $_ }

$largeFiles = @(Get-ChildItem -Path $scanRoots -File -Recurse -Force -ErrorAction SilentlyContinue |
    Sort-Object Length -Descending |
    Select-Object -First 20 |
    ForEach-Object {
        [PSCustomObject]@{
            Name     = $_.Name
            Folder   = $_.DirectoryName
            SizeMB   = [math]::Round($_.Length / 1MB, 1)
            SizeGB   = [math]::Round($_.Length / 1GB, 2)
            Modified = $_.LastWriteTime.ToString('yyyy-MM-dd')
            Ext      = $_.Extension.ToLower()
        }
    })

# Hidden System Files (hiberfil.sys, pagefile.sys, swapfile.sys)
$hiddenHogs = @()
$sysRoot = "$env:SystemDrive\"
$sysNotes = @{
    "hiberfil.sys" = "Hibernation / Fast Startup image (disable via: powercfg -h off)"
    "pagefile.sys" = "Virtual memory swap file (managed by Windows)"
    "swapfile.sys" = "Modern/UWP app suspension file (managed by Windows)"
}

$rootSysFiles = @(Get-ChildItem -Path $sysRoot -Force -File -ErrorAction SilentlyContinue |
    Where-Object { $sysNotes.ContainsKey($_.Name.ToLower()) })

foreach ($fi in $rootSysFiles) {
    $hiddenHogs += [PSCustomObject]@{
        Item   = $fi.Name
        Type   = "System File"
        SizeMB = [math]::Round($fi.Length / 1MB, 1)
        Note   = $sysNotes[$fi.Name.ToLower()]
    }
}

# Fallback for pagefile.sys via CIM if directory listing missed it
if (-not ($hiddenHogs | Where-Object { $_.Item -ieq "pagefile.sys" })) {
    $pf = Get-CimInstance Win32_PageFileUsage -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($pf -and $pf.AllocatedBaseSize -gt 0) {
        $hiddenHogs += [PSCustomObject]@{
            Item   = "pagefile.sys"
            Type   = "System File"
            SizeMB = [math]::Round($pf.AllocatedBaseSize, 1)
            Note   = $sysNotes["pagefile.sys"]
        }
    }
}

# Browser Caches (Edge, Chrome, Brave, Firefox)
$browserCaches = @(
    @{ Name = "Microsoft Edge Cache"; Path = "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default\Cache" },
    @{ Name = "Google Chrome Cache";  Path = "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Cache" },
    @{ Name = "Brave Browser Cache";  Path = "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data\Default\Cache" },
    @{ Name = "Firefox Cache";        Path = "$env:LOCALAPPDATA\Mozilla\Firefox\Profiles" }
)
$browserCacheTotalMB = 0
foreach ($bc in $browserCaches) {
    if (Test-Path $bc.Path) {
        $mb = if ($bc.Name -eq "Firefox Cache") {
            $bytes = (Get-ChildItem -Path $bc.Path -Directory -Filter "cache2" -Recurse -ErrorAction SilentlyContinue |
                ForEach-Object { Get-ChildItem -Path $_.FullName -File -Recurse -Force -ErrorAction SilentlyContinue } |
                Measure-Object -Property Length -Sum).Sum
            if ($bytes) { [math]::Round($bytes / 1MB, 1) } else { 0 }
        } else {
            Get-FolderSizeMB $bc.Path
        }
        if ($mb -gt 0) {
            $browserCacheTotalMB += $mb
            $hiddenHogs += [PSCustomObject]@{
                Item   = $bc.Name
                Type   = "Browser Cache"
                SizeMB = $mb
                Note   = "Clear from browser settings (safe to reclaim)"
            }
        }
    }
}

# Opt-in Duplicate File Finder (files >= 1 MB in user profile folders)
$duplicates = @()
if ($FindDuplicates) {
    Write-Host "Scanning for duplicate files (SHA-256)..." -ForegroundColor Cyan
    $sizeGroups = @(Get-ChildItem -Path $scanRoots -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Length -ge 1MB } |
        Group-Object Length |
        Where-Object { $_.Count -gt 1 })

    $hashMap = @{}
    foreach ($grp in $sizeGroups) {
        foreach ($file in $grp.Group) {
            try {
                $hash = (Get-FileHash -Path $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
                if (-not $hashMap.ContainsKey($hash)) { $hashMap[$hash] = @() }
                $hashMap[$hash] += $file
            } catch {}
        }
    }

    foreach ($h in $hashMap.Keys) {
        $files = $hashMap[$h]
        if ($files.Count -gt 1) {
            $first = $files[0]
            $sizeMB = [math]::Round($first.Length / 1MB, 1)
            $wastedMB = [math]::Round(($first.Length * ($files.Count - 1)) / 1MB, 1)
            $duplicates += [PSCustomObject]@{
                Name     = $first.Name
                Copies   = $files.Count
                SizeMB   = $sizeMB
                WastedMB = $wastedMB
                Paths    = ($files | Select-Object -ExpandProperty FullName) -join " | "
            }
        }
    }
    $duplicates = @($duplicates | Sort-Object WastedMB -Descending | Select-Object -First 30)
}

# -- 3A. INSTALLED SOFTWARE -----------------------------------------------------
Write-Host "Cataloging installed software..." -ForegroundColor Cyan

$regPaths = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
)

$software = @(Get-ItemProperty $regPaths -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -and $_.SystemComponent -ne 1 } |
    ForEach-Object {
        $sizeMB = if ($_.EstimatedSize) { [math]::Round($_.EstimatedSize / 1024, 1) } else { 0 }
        $dateFmt = ""
        if ($_.InstallDate -match '^\d{8}$') {
            $dateFmt = "$($_.InstallDate.Substring(0,4))-$($_.InstallDate.Substring(4,2))-$($_.InstallDate.Substring(6,2))"
        }
        [PSCustomObject]@{
            Name        = $_.DisplayName
            Version     = $_.DisplayVersion
            Publisher   = $_.Publisher
            SizeMB      = $sizeMB
            InstallDate = $dateFmt
        }
    } | Sort-Object SizeMB -Descending -Unique)

# -- 3B. OUTDATED SOFTWARE CHECK (VIA WINGET) ----------------------------------
Write-Host "Checking for outdated apps via winget..." -ForegroundColor Cyan
$outdatedApps = @()
if (Get-Command winget -ErrorAction SilentlyContinue) {
    $job = Start-Job -ScriptBlock {
        winget upgrade --include-unknown --accept-source-agreements 2>$null
    }
    if (Wait-Job $job -Timeout 25) {
        $rawLines = Receive-Job $job
        $headerIdx = -1
        for ($i = 0; $i -lt $rawLines.Count; $i++) {
            if ($rawLines[$i] -match '^Name\s+Id\s+Version\s+Available') {
                $headerIdx = $i
                break
            }
        }
        if ($headerIdx -ge 0 -and ($headerIdx + 2) -lt $rawLines.Count) {
            $hdr = $rawLines[$headerIdx]
            $idStart    = $hdr.IndexOf('Id')
            $verStart   = $hdr.IndexOf('Version')
            $availStart = $hdr.IndexOf('Available')
            $srcStart   = $hdr.IndexOf('Source')

            for ($i = $headerIdx + 2; $i -lt $rawLines.Count; $i++) {
                $line = $rawLines[$i]
                if ([string]::IsNullOrWhiteSpace($line) -or $line -match '^\d+\s+upgrades?\s+available' -or $line -match '^The following packages') {
                    break
                }
                if ($line.Length -le $availStart) { continue }
                $name  = $line.Substring(0, $idStart).Trim()
                $id    = $line.Substring($idStart, $verStart - $idStart).Trim()
                $cur   = $line.Substring($verStart, $availStart - $verStart).Trim()
                $avail = if ($srcStart -gt $availStart -and $line.Length -gt $srcStart) {
                    $line.Substring($availStart, $srcStart - $availStart).Trim()
                } else {
                    $line.Substring($availStart).Trim()
                }
                if ($name -and $id) {
                    $outdatedApps += [PSCustomObject]@{
                        Name      = $name
                        Id        = $id
                        Current   = $cur
                        Available = $avail
                        Command   = "winget upgrade --id $id"
                    }
                }
            }
        }
    }
    Stop-Job $job -ErrorAction SilentlyContinue
    Remove-Job $job -Force -ErrorAction SilentlyContinue
}

# -- 4. STARTUP ITEMS (ENABLED ONLY) -------------------------------------------
$startupTargets = @(
    @{ Run = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run";             Approved = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";   Scope = "User" },
    @{ Run = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run";             Approved = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";   Scope = "System" },
    @{ Run = "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"; Approved = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32"; Scope = "System" }
)

$startups = @()
foreach ($t in $startupTargets) {
    if (-not (Test-Path $t.Run)) { continue }

    $approvedProps = $null
    if (Test-Path $t.Approved) {
        $approvedProps = Get-ItemProperty $t.Approved -ErrorAction SilentlyContinue
    }

    $props = (Get-ItemProperty $t.Run).PSObject.Properties |
        Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' }

    foreach ($p in $props) {
        $isEnabled = $true
        if ($approvedProps -and ($approvedProps.PSObject.Properties.Name -contains $p.Name)) {
            $bytes = [byte[]]$approvedProps.($p.Name)
            if ($bytes.Length -gt 0 -and ($bytes[0] % 2 -eq 1)) {
                $isEnabled = $false
            }
        }

        if ($isEnabled) {
            $startups += [PSCustomObject]@{
                Name    = $p.Name
                Command = $p.Value
                Scope   = $t.Scope
            }
        }
    }
}

# Non-Microsoft Enabled Scheduled Tasks
$scheduledTasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue |
    Where-Object {
        $_.State -ne 'Disabled' -and
        $_.TaskPath -notlike '\Microsoft\*' -and
        $_.Author -notmatch 'Microsoft'
    } | ForEach-Object {
        $action = ($_.Actions | Select-Object -First 1)
        $cmd = if ($action -and $action.Execute) { "$($action.Execute) $($action.Arguments)".Trim() } else { "N/A" }
        $info = $_ | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
        [PSCustomObject]@{
            Name    = $_.TaskName
            Path    = $_.TaskPath
            State   = [string]$_.State
            LastRun = if ($info -and $info.LastRunTime -and $info.LastRunTime.Year -gt 2000) { $info.LastRunTime.ToString('yyyy-MM-dd HH:mm') } else { "Never" }
            Command = $cmd
        }
    } | Sort-Object Name)

# -- 5. SECURITY & VULNERABILITIES ---------------------------------------------
Write-Host "Running security & vulnerability checks..." -ForegroundColor Cyan
$vulns = @()

# Windows Defender Status
try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    if (-not $mp.RealTimeProtectionEnabled) {
        $vulns += [PSCustomObject]@{
            Severity = "High"
            Category = "Antivirus"
            Title    = "Windows Defender real-time protection is OFF"
            Detail   = "Real-time malware scanning is disabled. (Safe only if you run a third-party AV.)"
            Fix      = "Enable in Windows Security > Virus & threat protection, or run: Set-MpPreference -DisableRealtimeMonitoring `$false"
        }
    }
    if ($mp.AntivirusSignatureAge -ge 7) {
        $vulns += [PSCustomObject]@{
            Severity = "Medium"
            Category = "Antivirus"
            Title    = "Defender virus definitions are $($mp.AntivirusSignatureAge) days old"
            Detail   = "Outdated signatures miss newly discovered threats and ransomware variants."
            Fix      = "Run as Admin: Update-MpSignature"
        }
    }
} catch {}

# Firewall Profiles
$fwProfiles = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue)
$disabledFw = @($fwProfiles | Where-Object { -not $_.Enabled })
if ($disabledFw.Count -gt 0) {
    $names = ($disabledFw | ForEach-Object { $_.Name }) -join ", "
    $vulns += [PSCustomObject]@{
        Severity = "High"
        Category = "Firewall"
        Title    = "Windows Firewall disabled on: $names"
        Detail   = "Disabled firewall profiles expose local services and ports to your network."
        Fix      = "Run as Admin: Set-NetFirewallProfile -Profile $($names -replace ' ', '') -Enabled True"
    }
}

# BitLocker Encryption
try {
    $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
    if ($bl.ProtectionStatus -ne 'On' -and $bl.VolumeStatus -eq 'FullyDecrypted') {
        $vulns += [PSCustomObject]@{
            Severity = "Medium"
            Category = "Encryption"
            Title    = "OS drive ($env:SystemDrive) is not encrypted with BitLocker"
            Detail   = "If this machine is lost or stolen, data on the drive can be read directly."
            Fix      = "Enable BitLocker in Control Panel > BitLocker Drive Encryption and back up the recovery key."
        }
    }
} catch {}

# SMBv1 Protocol
$smbKey = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -ErrorAction SilentlyContinue
if ($smbKey -and $smbKey.SMB1 -eq 1) {
    $vulns += [PSCustomObject]@{
        Severity = "High"
        Category = "Network"
        Title    = "Legacy SMBv1 protocol is enabled"
        Detail   = "SMBv1 is deprecated and vulnerable to wormable exploits like WannaCry/EternalBlue."
        Fix      = "Run as Admin: Set-SmbServerConfiguration -EnableSMB1Protocol `$false -Force"
    }
}

# UAC Check
$uac = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -ErrorAction SilentlyContinue
if ($uac -and $uac.EnableLUA -eq 0) {
    $vulns += [PSCustomObject]@{
        Severity = "High"
        Category = "Access Control"
        Title    = "User Account Control (UAC) is disabled"
        Detail   = "Apps can silently elevate to Administrator without prompting you."
        Fix      = "Open 'Change User Account Control settings' and move the slider back to the default level."
    }
}

# RDP Check
$rdp = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -ErrorAction SilentlyContinue
if ($rdp -and $rdp.fDenyTSConnections -eq 0) {
    $vulns += [PSCustomObject]@{
        Severity = "Low"
        Category = "Remote Access"
        Title    = "Remote Desktop (RDP) is enabled"
        Detail   = "Port 3389 is open for remote logins. Fine on a trusted LAN, risky if port-forwarded."
        Fix      = "Disable if unused: Settings > System > Remote Desktop > Off, or verify NLA is enforced."
    }
}

# Guest Account
$guest = Get-LocalUser -Name "Guest" -ErrorAction SilentlyContinue
if ($guest -and $guest.Enabled) {
    $vulns += [PSCustomObject]@{
        Severity = "High"
        Category = "Accounts"
        Title    = "Built-in Guest account is enabled"
        Detail   = "Allows unauthenticated local access without a password."
        Fix      = "Run as Admin: Disable-LocalUser -Name Guest"
    }
}

# Patching / Last HotFix
$lastFix = Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
if ($lastFix) {
    $daysSincePatch = [math]::Round(((Get-Date) - $lastFix.InstalledOn).TotalDays, 0)
    if ($daysSincePatch -ge 45) {
        $vulns += [PSCustomObject]@{
            Severity = "Medium"
            Category = "Patching"
            Title    = "No Windows HotFix installed in $daysSincePatch days"
            Detail   = "Last recorded update was $($lastFix.HotFixID) on $($lastFix.InstalledOn.ToString('yyyy-MM-dd'))."
            Fix      = "Open Settings > Windows Update and install pending security patches."
        }
    }
}

# BIOS Age
if ($biosAgeDays -ge 730) {
    $years = [math]::Round($biosAgeDays / 365, 1)
    $vulns += [PSCustomObject]@{
        Severity = "Low"
        Category = "Firmware"
        Title    = "BIOS firmware is ~$years years old"
        Detail   = "Current BIOS $($bios.SMBIOSBIOSVersion) dated $($biosDate.ToString('yyyy-MM-dd')). Older firmware may miss CPU/UEFI security mitigations."
        Fix      = "Check your manufacturer support utility (e.g., Dell SupportAssist / Command Update) for BIOS updates."
    }
}

# Risky Listening Ports
$riskyMap = @{
    21   = "FTP (unencrypted)"
    23   = "Telnet (unencrypted)"
    139  = "NetBIOS"
    445  = "SMB File Sharing"
    3389 = "RDP"
    5900 = "VNC"
}
$listening = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
    Where-Object { $_.LocalAddress -notin @('127.0.0.1','::1') -and $riskyMap.ContainsKey([int]$_.LocalPort) } |
    Select-Object -Property LocalPort -Unique)
foreach ($lp in $listening) {
    $listenPort = [int]$lp.LocalPort
    $svc  = $riskyMap[$listenPort]
    $sev  = if ($listenPort -in @(21, 23)) { "High" } else { "Low" }
    $vulns += [PSCustomObject]@{
        Severity = $sev
        Category = "Open Port"
        Title    = "Port $listenPort ($svc) is listening on the network"
        Detail   = "Service is bound to a non-loopback address and may be reachable by other devices on your LAN."
        Fix      = "Confirm you actively need $svc; restrict via Windows Firewall or disable the associated service."
    }
}

if ($vulns.Count -eq 0) {
    $vulns += [PSCustomObject]@{
        Severity = "OK"
        Category = "Security"
        Title    = "No major configuration vulnerabilities detected"
        Detail   = "Defender, Firewall, UAC, SMBv1, Guest account, and patch recency all look healthy."
        Fix      = "Continue keeping Windows Update, browsers, and firmware up to date."
    }
}

# -- 6A. HARDWARE UPGRADE SUGGESTIONS -------------------------------------------
Write-Host "Evaluating hardware upgrade opportunities..." -ForegroundColor Cyan
$upgrades = @()

$usedSlots = $ramSticks.Count
$openSlots = [math]::Max(0, $totalRamSlots - $usedSlots)

if ($openSlots -gt 0) {
    $upgrades += [PSCustomObject]@{
        Priority       = if ($usedSlots -eq 1) { "High" } else { "Low" }
        Component      = "Memory (Slots)"
        Title          = "$openSlots of $totalRamSlots RAM slots are open"
        CurrentState   = "$usedSlots installed ($totalRamGB GB total)"
        Recommendation = if ($usedSlots -eq 1) {
            "Adding a matching stick enables dual-channel bandwidth, noticeably boosting responsiveness and iGPU performance."
        } else {
            "You can expand capacity without replacing existing sticks by populating the $openSlots open slot(s)."
        }
    }
}

# RAM Speed Mismatch
$uniqueSpeeds = @($ramSticks | Select-Object -ExpandProperty SpeedMHz -Unique)
if ($uniqueSpeeds.Count -gt 1) {
    $minSpd = ($uniqueSpeeds | Measure-Object -Minimum).Minimum
    $upgrades += [PSCustomObject]@{
        Priority       = "Medium"
        Component      = "Memory (Speed)"
        Title          = "Mixed RAM speeds detected ($($uniqueSpeeds -join ' / ') MHz)"
        CurrentState   = "All modules throttle down to $minSpd MHz"
        Recommendation = "Match RAM modules to the highest rated speed supported by your CPU/motherboard for peak bandwidth."
    }
}

# RAM Capacity Headroom
if ($maxRamGB -gt 0 -and $totalRamGB -lt $maxRamGB) {
    $prio = if ($ramPct -ge 75 -or $totalRamGB -lt 16) { "High" } elseif ($totalRamGB -lt 32) { "Medium" } else { "Low" }
    $upgrades += [PSCustomObject]@{
        Priority       = $prio
        Component      = "Memory (Capacity)"
        Title          = "RAM headroom available (up to ~$maxRamGB GB supported)"
        CurrentState   = "$totalRamGB GB installed ($ramPct% currently in use)"
        Recommendation = if ($totalRamGB -ge 32) {
            "Current capacity is already generous for most workloads; only upgrade if running heavy VMs, local LLMs, or large video edits."
        } else {
            "Upgrading to $([math]::Min($maxRamGB, [math]::Max(32, [math]::Ceiling($totalRamGB * 2)))) GB will reduce paging under heavy multitasking."
        }
    }
}

# Storage / Physical Disks
foreach ($pd in $physicalDisks) {
    if ($pd.Health -and $pd.Health -ne 'Healthy') {
        $upgrades += [PSCustomObject]@{
            Priority       = "High"
            Component      = "Storage (Health)"
            Title          = "Disk health warning on $($pd.Name)"
            CurrentState   = "Status: $($pd.Health) ($($pd.SizeGB) GB $($pd.BusType))"
            Recommendation = "Back up data immediately and plan to replace this drive before failure."
        }
    }
    if ($null -ne $pd.WearPct -and $pd.WearPct -ge 80) {
        $upgrades += [PSCustomObject]@{
            Priority       = "High"
            Component      = "Storage (Wear)"
            Title          = "High SSD/NVMe wear on $($pd.Name) ($($pd.WearPct)% used)"
            CurrentState   = "Power-on hours: $(if ($null -ne $pd.PowerOnHours) { $pd.PowerOnHours } else { 'N/A' })"
            Recommendation = "This drive is approaching the end of its rated write endurance. Back up data and plan a replacement."
        }
    }
    if ($null -ne $pd.TempC -and $pd.TempC -ge 65) {
        $upgrades += [PSCustomObject]@{
            Priority       = "Medium"
            Component      = "Storage (Thermal)"
            Title          = "Elevated drive temperature on $($pd.Name) ($($pd.TempC) C)"
            CurrentState   = "Sustained temps above 65 C can cause thermal throttling and shorten flash lifespan"
            Recommendation = "Check laptop airflow, dust the vents, or ensure the M.2 thermal pad is seated properly."
        }
    }
    if (($null -ne $pd.ReadErrors -and $pd.ReadErrors -gt 0) -or ($null -ne $pd.WriteErrors -and $pd.WriteErrors -gt 0)) {
        $upgrades += [PSCustomObject]@{
            Priority       = "High"
            Component      = "Storage (SMART Errors)"
            Title          = "Uncorrected read/write errors on $($pd.Name)"
            CurrentState   = "Read errors: $($pd.ReadErrors) | Write errors: $($pd.WriteErrors)"
            Recommendation = "Back up immediately and run a full surface scan or prepare to replace the drive."
        }
    }
    if ($pd.MediaType -eq 'HDD') {
        $upgrades += [PSCustomObject]@{
            Priority       = "High"
            Component      = "Storage (Speed)"
            Title          = "Mechanical HDD detected: $($pd.Name)"
            CurrentState   = "$($pd.SizeGB) GB spinning disk ($($pd.BusType))"
            Recommendation = "Swap to a SATA or NVMe SSD for dramatically faster load times, lower noise, and better reliability."
        }
    } elseif ($pd.MediaType -eq 'SSD' -and $pd.BusType -eq 'SATA') {
        $upgrades += [PSCustomObject]@{
            Priority       = "Low"
            Component      = "Storage (Speed)"
            Title          = "SATA SSD in use: $($pd.Name)"
            CurrentState   = "$($pd.SizeGB) GB SATA SSD (~550 MB/s cap)"
            Recommendation = "If your motherboard has a spare M.2 NVMe slot, moving to NVMe offers 5x-12x higher sequential throughput."
        }
    }
}

# Storage Capacity Pressure
foreach ($d in $drives) {
    if ($d.UsedPct -ge 80) {
        $upgrades += [PSCustomObject]@{
            Priority       = "High"
            Component      = "Storage (Capacity)"
            Title          = "$($d.Drive) is running low on headroom ($($d.UsedPct)% full)"
            CurrentState   = "$($d.FreeGB) GB free of $($d.SizeGB) GB"
            Recommendation = "After clearing reclaimable files, consider adding a secondary NVMe SSD or upgrading $($d.Drive) to double capacity."
        }
    }
}

# BIOS / Firmware note for upgrades
if ($biosAgeDays -ge 730) {
    $upgrades += [PSCustomObject]@{
        Priority       = "Low"
        Component      = "Firmware"
        Title          = "Update BIOS before major hardware upgrades"
        CurrentState   = "BIOS $($bios.SMBIOSBIOSVersion) ($($biosDate.ToString('yyyy-MM-dd')))"
        Recommendation = "Newer BIOS releases often improve NVMe/RAM compatibility and thermal/fan curves."
    }
}

if ($upgrades.Count -eq 0) {
    $upgrades += [PSCustomObject]@{
        Priority       = "OK"
        Component      = "Hardware"
        Title          = "Hardware configuration is well balanced"
        CurrentState   = "$totalRamGB GB RAM, healthy storage"
        Recommendation = "No immediate hardware upgrades needed."
    }
}

# Battery Wear Check
if ($batteryInfo -and $null -ne $batteryInfo.HealthPct) {
    if ($batteryInfo.HealthPct -lt 70) {
        $upgrades += [PSCustomObject]@{
            Priority       = "High"
            Component      = "Battery"
            Title          = "Battery is significantly degraded ($($batteryInfo.HealthPct)% health remaining)"
            CurrentState   = "$($batteryInfo.Full_mWh) mWh full charge vs. $($batteryInfo.Design_mWh) mWh design ($($batteryInfo.WearPct)% wear)"
            Recommendation = "Replacing the battery will restore unplugged runtime and prevent sudden shutdowns under heavy load."
        }
    } elseif ($batteryInfo.HealthPct -lt 85) {
        $upgrades += [PSCustomObject]@{
            Priority       = "Low"
            Component      = "Battery"
            Title          = "Moderate battery wear ($($batteryInfo.HealthPct)% health remaining)"
            CurrentState   = "$($batteryInfo.Full_mWh) mWh full charge vs. $($batteryInfo.Design_mWh) mWh design"
            Recommendation = "Still serviceable, though worth keeping an eye on if unplugged runtime starts feeling short."
        }
    }
}

# -- 6B. NETWORK INSIGHTS ------------------------------------------------------
Write-Host "Collecting network telemetry..." -ForegroundColor Cyan
$netInsights = @()

# Active Adapters & Link Speeds
$netAdapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object {
    $stats = Get-NetAdapterStatistics -Name $_.Name -ErrorAction SilentlyContinue
    $rxErr = if ($stats) { [int64]$stats.ReceivedPacketErrors + [int64]$stats.ReceivedDiscardedPackets } else { 0 }
    $txErr = if ($stats) { [int64]$stats.OutboundPacketErrors + [int64]$stats.OutboundDiscardedPackets } else { 0 }
    [PSCustomObject]@{
        Name       = $_.Name
        Interface  = $_.InterfaceDescription
        Status     = [string]$_.Status
        LinkSpeed  = $_.LinkSpeed
        MediaType  = [string]$_.PhysicalMediaType
        Virtual    = [bool]$_.Virtual
        RxDropsErr = $rxErr
        TxDropsErr = $txErr
    }
})

# Wi-Fi Band & Signal (if connected)
$wifiInfo = [PSCustomObject]@{ Connected = $false; SSID = ""; Band = ""; Channel = ""; Signal = ""; Radio = "" }
$wlanRaw = netsh wlan show interfaces 2>$null
if ($wlanRaw -match 'State\s*:\s*connected') {
    $wifiInfo.Connected = $true
    foreach ($line in $wlanRaw) {
        if ($line -match '^\s*SSID\s*:\s*(.+)$')       { $wifiInfo.SSID    = $Matches[1].Trim() }
        if ($line -match '^\s*Band\s*:\s*(.+)$')       { $wifiInfo.Band    = $Matches[1].Trim() }
        if ($line -match '^\s*Channel\s*:\s*(.+)$')    { $wifiInfo.Channel = $Matches[1].Trim() }
        if ($line -match '^\s*Signal\s*:\s*(.+)$')     { $wifiInfo.Signal  = $Matches[1].Trim() }
        if ($line -match '^\s*Radio type\s*:\s*(.+)$') { $wifiInfo.Radio   = $Matches[1].Trim() }
    }
    if ($wifiInfo.Band -match '2\.4') {
        $netInsights += [PSCustomObject]@{
            Severity = "Medium"; Category = "Wi-Fi"
            Title    = "Connected on 2.4 GHz band ($($wifiInfo.SSID))"
            Detail   = "Channel $($wifiInfo.Channel), Signal $($wifiInfo.Signal), $($wifiInfo.Radio). 2.4 GHz is more congested and much slower than 5 GHz / 6 GHz."
            Action   = "Move closer to the router or switch to a 5 GHz / 6 GHz network if available."
        }
    }
}

# Active IP, Gateway, DNS & Profile
$activeIpCfg = Get-NetIPConfiguration -ErrorAction SilentlyContinue |
    Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' } |
    Select-Object -First 1

$gatewayIP = if ($activeIpCfg) { [string]$activeIpCfg.IPv4DefaultGateway.NextHop } else { "" }
$localIP   = if ($activeIpCfg -and $activeIpCfg.IPv4Address) { [string]$activeIpCfg.IPv4Address[0].IPAddress } else { "" }
$dnsList   = if ($activeIpCfg -and $activeIpCfg.DNSServer) {
    @($activeIpCfg.DNSServer | Where-Object { $_.AddressFamily -eq 2 } | Select-Object -ExpandProperty ServerAddresses) -join ", "
} else { "N/A" }
$netProfile = if ($activeIpCfg -and $activeIpCfg.NetProfile) { [string]$activeIpCfg.NetProfile.NetworkCategory } else { "Unknown" }

if ($netProfile -eq 'Public') {
    $netInsights += [PSCustomObject]@{
        Severity = "Low"; Category = "Profile"
        Title    = "Active network profile is set to 'Public'"
        Detail   = "Public mode blocks local file sharing and device discovery on your LAN."
        Action   = "If this is your home network, switch it to Private in Settings > Network & internet."
    }
}

# Check for Ethernet stuck at 100 Mbps or high packet errors
foreach ($ad in ($netAdapters | Where-Object { $_.Status -eq 'Up' -and -not $_.Virtual })) {
    if ($ad.MediaType -match '802\.3' -and $ad.LinkSpeed -match '^100\s*Mbps') {
        $netInsights += [PSCustomObject]@{
            Severity = "Medium"; Category = "Link Speed"
            Title    = "Ethernet '$($ad.Name)' is negotiated at only 100 Mbps"
            Detail   = "A bad Cat5/Cat5e cable, bent pin, or older switch port caps speeds to 100 Mbps instead of 1 Gbps+."
            Action   = "Check/replace the Ethernet cable or verify the switch/router port speed."
        }
    }
    if (($ad.RxDropsErr + $ad.TxDropsErr) -ge 100) {
        $netInsights += [PSCustomObject]@{
            Severity = "Medium"; Category = "Stability"
            Title    = "Packet errors/discards detected on '$($ad.Name)'"
            Detail   = "RX: $($ad.RxDropsErr), TX: $($ad.TxDropsErr) dropped/errored packets since boot."
            Action   = "Update the NIC driver, swap the cable (if wired), or check Wi-Fi interference."
        }
    }
}

# Gateway vs Internet Latency (quick 3-ping sample each)
function Get-AvgPingMs {
    param([string]$Target)
    if (-not $Target) { return $null }
    $pings = @(Test-Connection -ComputerName $Target -Count 3 -ErrorAction SilentlyContinue)
    if ($pings.Count -eq 0) { return $null }
    return [math]::Round((($pings | Measure-Object -Property ResponseTime -Average).Average), 1)
}
$gwPingMs   = Get-AvgPingMs $gatewayIP
$inetPingMs = Get-AvgPingMs "1.1.1.1"

if ($gwPingMs -ne $null -and $gwPingMs -ge 15) {
    $netInsights += [PSCustomObject]@{
        Severity = "Medium"; Category = "Latency"
        Title    = "High local gateway latency ($gwPingMs ms to $gatewayIP)"
        Detail   = "Your connection to the router itself is slow (wired should be <2 ms, Wi-Fi typically <10 ms)."
        Action   = "Check Wi-Fi signal/interference or restart your router."
    }
}

if ($netInsights.Count -eq 0) {
    $netInsights += [PSCustomObject]@{
        Severity = "OK"; Category = "Network"
        Title    = "Network connection looks healthy"
        Detail   = "No link-speed bottlenecks, excessive packet errors, or gateway latency spikes detected."
        Action   = "No action needed."
    }
}

# Listening Ports -> Owning Process
$listeningPorts = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
    Where-Object { $_.LocalAddress -notin @('::1') } |
    Select-Object -Property LocalAddress, LocalPort, OwningProcess -Unique |
    Sort-Object LocalPort | ForEach-Object {
        $procName = (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName
        [PSCustomObject]@{
            Port    = $_.LocalPort
            Address = $_.LocalAddress
            PID     = $_.OwningProcess
            Process = if ($procName) { $procName } else { "System/Unknown" }
        }
    })

# -- 6C. EVENT LOG & RELIABILITY SNAPSHOT (LAST 7 DAYS) ------------------------
Write-Host "Scanning Event Logs (last 7 days)..." -ForegroundColor Cyan
$evCutoff = (Get-Date).AddDays(-7)
$evInsights = @()

# Pull Critical (1) & Error (2) from System log + Disk/WHEA Warnings (3)
$sysEventsRaw = @(Get-WinEvent -FilterHashtable @{
    LogName   = 'System'
    Level     = @(1, 2)
    StartTime = $evCutoff
} -MaxEvents 150 -ErrorAction SilentlyContinue)

$hwWarnRaw = @(Get-WinEvent -FilterHashtable @{
    LogName      = 'System'
    Level        = 3
    ProviderName = @('disk', 'Microsoft-Windows-WHEA-Logger', 'Ntfs', 'nvlddmkm', 'Display')
    StartTime    = $evCutoff
} -MaxEvents 50 -ErrorAction SilentlyContinue)

$allSysEvents = @($sysEventsRaw + $hwWarnRaw | Sort-Object TimeCreated -Descending)

# Counts for high-signal event categories
$unexpectedShutdowns = @($allSysEvents | Where-Object {
    ($_.Id -eq 41 -and $_.ProviderName -eq 'Microsoft-Windows-Kernel-Power') -or
    ($_.Id -eq 6008 -and $_.ProviderName -eq 'EventLog')
}).Count

$bsodCount = @($allSysEvents | Where-Object {
    $_.Id -eq 1001 -and $_.ProviderName -match 'WER-SystemErrorReporting|BugCheck'
}).Count

$wheaCount = @($allSysEvents | Where-Object {
    $_.ProviderName -eq 'Microsoft-Windows-WHEA-Logger'
}).Count

$diskErrCount = @($allSysEvents | Where-Object {
    $_.ProviderName -in @('disk', 'Ntfs', 'storahci', 'stornvme')
}).Count

$gpuResetCount = @($allSysEvents | Where-Object {
    $_.ProviderName -in @('nvlddmkm', 'amdkmdag', 'igfx', 'Display') -or $_.Id -eq 4101
}).Count

# Application crashes (1000) & hangs (1002)
$appErrRaw = @(Get-WinEvent -FilterHashtable @{
    LogName   = 'Application'
    Level     = 2
    Id        = @(1000, 1002)
    StartTime = $evCutoff
} -MaxEvents 100 -ErrorAction SilentlyContinue)

$topAppCrashes = @($appErrRaw | ForEach-Object {
    $appName = "Unknown"
    if ($_.Message -match 'Faulting application name:\s*([^,\r\n]+)') {
        $appName = $Matches[1].Trim()
    } elseif ($_.Message -match 'The program\s+([^\s]+)\s+version') {
        $appName = $Matches[1].Trim()
    }
    [PSCustomObject]@{ App = $appName; Id = $_.Id; Time = $_.TimeCreated }
} | Group-Object App | Sort-Object Count -Descending | Select-Object -First 10 | ForEach-Object {
    [PSCustomObject]@{
        App   = $_.Name
        Count = $_.Count
        Last  = ($_.Group | Sort-Object Time -Descending | Select-Object -First 1).Time.ToString('yyyy-MM-dd HH:mm')
    }
})

# Recent notable System events for the table (capped at 40)
$recentSysEvents = @($allSysEvents | Select-Object -First 40 | ForEach-Object {
    $msg = ($_.Message -replace '\s+', ' ').Trim()
    if ($msg.Length -gt 180) { $msg = $msg.Substring(0, 177) + "..." }
    [PSCustomObject]@{
        Time     = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm')
        Level    = [string]$_.LevelDisplayName
        Source   = $_.ProviderName
        Id       = $_.Id
        Message  = $msg
    }
})

# Build plain-English reliability insights
if ($bsodCount -gt 0) {
    $evInsights += [PSCustomObject]@{
        Severity = "High"; Category = "BSOD"
        Title    = "$bsodCount Blue Screen / BugCheck event(s) in the last 7 days"
        Detail   = "Windows recorded a fatal stop error and wrote a crash dump."
        Action   = "Inspect C:\Windows\Minidump with WinDbg or BlueScreenView to identify the faulting driver."
    }
}
if ($unexpectedShutdowns -gt 0) {
    $evInsights += [PSCustomObject]@{
        Severity = "Medium"; Category = "Power"
        Title    = "$unexpectedShutdowns unexpected shutdown / Kernel-Power 41 event(s)"
        Detail   = "Triggered when the PC loses power, crashes, or is hard-reset without shutting down cleanly."
        Action   = "If paired with freezes or reboots, check thermals, power/adapter stability, and recent driver updates."
    }
}
if ($wheaCount -gt 0) {
    $evInsights += [PSCustomObject]@{
        Severity = "High"; Category = "Hardware"
        Title    = "$wheaCount WHEA hardware error(s) detected"
        Detail   = "WHEA-Logger reports CPU, RAM, PCIe, or motherboard-level hardware faults."
        Action   = "Run Windows Memory Diagnostic (mdsched.exe) and check BIOS/chipset updates."
    }
}
if ($diskErrCount -gt 0) {
    $evInsights += [PSCustomObject]@{
        Severity = "High"; Category = "Storage"
        Title    = "$diskErrCount disk / NTFS error or warning event(s)"
        Detail   = "May indicate a failing drive, loose connection, or filesystem corruption."
        Action   = "Back up important data and run 'chkdsk C: /scan' in an elevated prompt."
    }
}
if ($gpuResetCount -gt 0) {
    $evInsights += [PSCustomObject]@{
        Severity = "Medium"; Category = "Graphics"
        Title    = "$gpuResetCount display driver reset / warning event(s)"
        Detail   = "The GPU driver stopped responding and recovered (or logged an error)."
        Action   = "Update your GPU driver cleanly or check GPU temperatures under load."
    }
}
foreach ($c in ($topAppCrashes | Where-Object { $_.Count -ge 3 })) {
    $evInsights += [PSCustomObject]@{
        Severity = "Low"; Category = "App Stability"
        Title    = "$($c.App) crashed or hung $($c.Count) times in 7 days"
        Detail   = "Last recorded failure: $($c.Last)."
        Action   = "Check for an update, repair/reinstall $($c.App), or inspect its logs."
    }
}
if ($evInsights.Count -eq 0) {
    $evInsights += [PSCustomObject]@{
        Severity = "OK"; Category = "Reliability"
        Title    = "No major stability issues in the last 7 days"
        Detail   = "Zero BSODs, unexpected shutdowns, WHEA errors, or disk warnings detected."
        Action   = "No action needed."
    }
}

# -- 7. OPTIMIZATION & ACTIONABLE INSIGHTS -------------------------------------
$insights = @()

foreach ($d in $drives) {
    if ($d.UsedPct -ge 85) {
        $insights += [PSCustomObject]@{
            Severity = "High"
            Category = "Storage"
            Title    = "Low free space on $($d.Drive) ($($d.UsedPct)% full)"
            Detail   = "Only $($d.FreeGB) GB remaining. SSDs lose write speed and Windows struggles with updates below 15% free."
            Action   = "Clear temp/cache files or move large media off $($d.Drive)."
        }
    }
}

$totalReclaimGB = [math]::Round(($userTempMB + $winTempMB + $wuCacheMB + $recycleMB + $staleDownloadsMB + $deliveryOptMB) / 1024, 2)
if ($totalReclaimGB -ge 1) {
    $insights += [PSCustomObject]@{
        Severity = "Medium"
        Category = "Cleanup"
        Title    = "~$totalReclaimGB GB of reclaimable space detected"
        Detail   = "Includes Temp files, Windows Update cache, Recycle Bin ($recycleMB MB), and $staleDownloadsCount Downloads older than 90 days ($staleDownloadsMB MB)."
        Action   = "Run Disk Cleanup (cleanmgr) / Storage Sense and prune old Downloads."
    }
}

if ($uptimeDays -ge 7) {
    $insights += [PSCustomObject]@{
        Severity = "Medium"
        Category = "Performance"
        Title    = "High uptime ($uptimeDays days without a full restart)"
        Detail   = "Windows Fast Startup hibernates the kernel instead of doing a clean reboot, allowing memory leaks and driver bloat to accumulate."
        Action   = "Perform a full Restart (Start > Power > Restart)."
    }
}

if ($ramPct -ge 80) {
    $insights += [PSCustomObject]@{
        Severity = "High"
        Category = "Memory"
        Title    = "High RAM utilization ($ramPct% used)"
        Detail   = "$usedRamGB GB of $totalRamGB GB is currently in use, which increases pagefile thrashing."
        Action   = "Close unused browser tabs/background apps or check Task Manager > Startup."
    }
}

if ($activePlan -match 'Power saver') {
    $insights += [PSCustomObject]@{
        Severity = "Medium"
        Category = "Power"
        Title    = "Power Saver plan is active"
        Detail   = "Current plan '$activePlan' aggressively throttles CPU clock speeds even when plugged in."
        Action   = "Switch to 'Balanced' or 'High performance' when on AC power."
    }
}

if ($startups.Count -ge 10) {
    $insights += [PSCustomObject]@{
        Severity = "Low"
        Category = "Boot Speed"
        Title    = "$($startups.Count) registry startup entries found"
        Detail   = "Excessive startup apps slow down login times and consume idle RAM."
        Action   = "Disable non-essential items in Task Manager > Startup apps."
    }
}

$pendingReboot = (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending") -or
                 (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")
if ($pendingReboot) {
    $insights += [PSCustomObject]@{
        Severity = "Medium"
        Category = "System"
        Title    = "Pending system reboot detected"
        Detail   = "Updates or installers are waiting for a restart to finish applying."
        Action   = "Restart your PC to clear pending update locks."
    }
}

if ($insights.Count -eq 0) {
    $insights += [PSCustomObject]@{
        Severity = "OK"
        Category = "Health"
        Title    = "No major bottlenecks detected"
        Detail   = "Disk space, uptime, RAM pressure, and power plan all look healthy."
        Action   = "Keep Windows Update and drivers current."
    }
}

# -- 8. OPTIONAL CSV EXPORT (FOR EXCEL PIVOT TABLES) ---------------------------
if ($ExportCsv) {
    $software | Export-Csv "$OutputDir\Software.csv" -NoTypeInformation
    $drives   | Export-Csv "$OutputDir\Drives.csv" -NoTypeInformation
    $startups | Export-Csv "$OutputDir\StartupItems.csv" -NoTypeInformation
    $insights | Export-Csv "$OutputDir\Insights.csv" -NoTypeInformation
    $vulns    | Export-Csv "$OutputDir\Vulnerabilities.csv" -NoTypeInformation
    $upgrades | Export-Csv "$OutputDir\HardwareUpgrades.csv" -NoTypeInformation
    $netAdapters    | Export-Csv "$OutputDir\NetworkAdapters.csv" -NoTypeInformation
    $listeningPorts | Export-Csv "$OutputDir\ListeningPorts.csv" -NoTypeInformation
    $recentSysEvents | Export-Csv "$OutputDir\EventLog_System.csv" -NoTypeInformation
    $topAppCrashes   | Export-Csv "$OutputDir\EventLog_AppCrashes.csv" -NoTypeInformation
    $largeFiles | Export-Csv "$OutputDir\LargeFiles.csv" -NoTypeInformation
    $outdatedApps | Export-Csv "$OutputDir\OutdatedSoftware.csv" -NoTypeInformation
    $topRamProcs | Export-Csv "$OutputDir\TopProcesses_RAM.csv" -NoTypeInformation
    $topCpuProcs | Export-Csv "$OutputDir\TopProcesses_CPU.csv" -NoTypeInformation
    $hiddenHogs | Export-Csv "$OutputDir\HiddenDiskHogs.csv" -NoTypeInformation
    $scheduledTasks | Export-Csv "$OutputDir\ScheduledTasks.csv" -NoTypeInformation
    Write-Host "CSV files exported to $OutputDir" -ForegroundColor Green
   
    if ($FindDuplicates) {
        $duplicates | Export-Csv "$OutputDir\Duplicates.csv" -NoTypeInformation
    }
}

# -- 9. BUILD SELF-CONTAINED HTML DASHBOARD ------------------------------------
# Load previous run snapshot for KPI trend deltas
$historyPath = Join-Path $OutputDir "last_audit.json"
$prevAudit = $null
if (Test-Path $historyPath) {
    try { $prevAudit = Get-Content $historyPath -Raw | ConvertFrom-Json } catch {}
}

# Overall Health Score (0-100) weighted across Security, Storage, Reliability & Performance
$score = 100
$secHigh = @($vulns | Where-Object { $_.Severity -eq 'High' }).Count
$secMed  = @($vulns | Where-Object { $_.Severity -eq 'Medium' }).Count
$secLow  = @($vulns | Where-Object { $_.Severity -eq 'Low' }).Count
$score -= ($secHigh * 12) + ($secMed * 5) + ($secLow * 2)

foreach ($d in $drives) {
    if ($d.UsedPct -ge 90) { $score -= 12 }
    elseif ($d.UsedPct -ge 80) { $score -= 6 }
}
if ($totalReclaimGB -ge 5) { $score -= 5 }
elseif ($totalReclaimGB -ge 2) { $score -= 2 }

$score -= ($bsodCount * 15) + ($wheaCount * 15) + ($diskErrCount * 10) + ($unexpectedShutdowns * 5) + ($gpuResetCount * 3)
if ($ramPct -ge 85) { $score -= 8 }
elseif ($ramPct -ge 75) { $score -= 4 }
if ($uptimeDays -ge 14) { $score -= 6 }
elseif ($uptimeDays -ge 7) { $score -= 3 }
if ($pendingReboot) { $score -= 4 }
if ($outdatedApps.Count -ge 10) { $score -= 5 }
elseif ($outdatedApps.Count -ge 5) { $score -= 2 }

$healthScore = [math]::Max(0, [math]::Min(100, [int][math]::Round($score)))
$healthGrade = if ($healthScore -ge 90) { "A" } elseif ($healthScore -ge 80) { "B" } elseif ($healthScore -ge 70) { "C" } elseif ($healthScore -ge 60) { "D" } else { "F" }

$currentSnapshot = [PSCustomObject]@{
    Date           = (Get-Date -Format "yyyy-MM-dd HH:mm")
    RamPct         = $ramPct
    TotalReclaimGB = $totalReclaimGB
    VulnCount      = @($vulns | Where-Object { $_.Severity -ne 'OK' }).Count
    AppCount       = $software.Count
    StartupCount   = $startups.Count
    OutdatedCount  = $outdatedApps.Count
    HealthScore    = $healthScore
}
$currentSnapshot | ConvertTo-Json | Set-Content -Path $historyPath -Encoding UTF8
$apiToken = [guid]::NewGuid().ToString("N")
$payload = [PSCustomObject]@{
    Generated      = (Get-Date -Format "yyyy-MM-dd HH:mm")
    ScriptPath     = $PSCommandPath
    Previous       = $prevAudit
    HealthScore    = $healthScore
    HealthGrade    = $healthGrade
    ComputerName   = $env:COMPUTERNAME
    Model          = "$($cs.Manufacturer) $($cs.Model)"
    OS             = "$($os.Caption) ($($os.Version))"
    BIOS           = "$($bios.SMBIOSBIOSVersion) ($(if ($biosDate) { $biosDate.ToString('yyyy-MM-dd') } else { 'N/A' }))"
    CPU            = $cpu.Name.Trim()
    Cores          = "$($cpu.NumberOfCores) cores / $($cpu.NumberOfLogicalProcessors) threads"
    RAM            = [PSCustomObject]@{
        TotalGB    = $totalRamGB
        UsedGB     = $usedRamGB
        FreeGB     = $freeRamGB
        Pct        = $ramPct
        TotalSlots = $totalRamSlots
        UsedSlots  = $usedSlots
        OpenSlots  = $openSlots
        MaxGB      = $maxRamGB
        Sticks     = $ramSticks
    }
    GPUs           = $gpus
    PhysicalDisks  = $physicalDisks
    Battery        = $batteryInfo
    TopRamProcs    = $topRamProcs
    TopCpuProcs    = $topCpuProcs
    UptimeDays     = $uptimeDays
    PowerPlan      = $activePlan
    Drives         = $drives
    ProfileFolders = $profileFolders
    LargeFiles     = $largeFiles
    HiddenHogs     = $hiddenHogs
    DuplicatesEnabled = [bool]$FindDuplicates
    Duplicates     = $duplicates
    ServerMode     = [bool]$Serve
    ApiToken       = if ($Serve) { $apiToken } else { "" }
    Reclaim        = @(
        [PSCustomObject]@{ Item = "User Temp (%TEMP%)"; SizeMB = $userTempMB },
        [PSCustomObject]@{ Item = "Windows Temp"; SizeMB = $winTempMB },
        [PSCustomObject]@{ Item = "Windows Update Cache"; SizeMB = $wuCacheMB },
        [PSCustomObject]@{ Item = "Delivery Optimization Cache"; SizeMB = $deliveryOptMB },
        [PSCustomObject]@{ Item = "Recycle Bin"; SizeMB = $recycleMB },
        [PSCustomObject]@{ Item = "Stale Downloads (>90d, $staleDownloadsCount files)"; SizeMB = $staleDownloadsMB }
    )
    TotalReclaimGB = $totalReclaimGB
    Software       = $software
    OutdatedApps   = $outdatedApps
    Startups       = $startups
    ScheduledTasks = $scheduledTasks
    Insights       = $insights
    Vulns          = $vulns
    Upgrades       = $upgrades

Network = [PSCustomObject]@{
        LocalIP        = $localIP
        Gateway        = $gatewayIP
        DNS            = $dnsList
        Profile        = $netProfile
        GatewayPingMs  = $gwPingMs
        InternetPingMs = $inetPingMs
        Wifi           = $wifiInfo
        Adapters       = $netAdapters
        Insights       = $netInsights
        ListeningPorts = $listeningPorts
    }

Events = [PSCustomObject]@{
        TotalSysErrors      = $sysEventsRaw.Count
        UnexpectedShutdowns = $unexpectedShutdowns
        BSODs               = $bsodCount
        WHEAErrors          = $wheaCount
        DiskErrors          = $diskErrCount
        GpuResets           = $gpuResetCount
        AppCrashTotal       = $appErrRaw.Count
        Insights            = $evInsights
        TopAppCrashes       = $topAppCrashes
        RecentSystem        = $recentSysEvents
    }

} | ConvertTo-Json -Depth 6

$htmlTemplate = @'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>System Audit Report</title>
<style>
  :root {
    --bg: #0f1117; --card: #171a23; --border: #262b38; --text: #e6e9f0;
    --muted: #8b94a7; --accent: #4f8cff; --ok: #2ecc71; --warn: #f1c40f; --high: #e74c3c;
  }
  * { box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
  body { margin: 0; background: var(--bg); color: var(--text); padding: 24px; }
  .wrap { max-width: 1200px; margin: 0 auto; }
  header { display: flex; justify-content: space-between; align-items: flex-end; flex-wrap: wrap; gap: 12px; margin-bottom: 20px; border-bottom: 1px solid var(--border); padding-bottom: 14px; }
  h1 { margin: 0; font-size: 22px; }
  h3 { margin: 0 0 12px 0; font-size: 16px; }
  .sub { color: var(--muted); font-size: 13px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; margin-bottom: 20px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; overflow-x: auto; }
  .kpi { font-size: 24px; font-weight: 700; margin-top: 6px; }
  .label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }
  .tabs { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 16px; }
  .tab { background: var(--card); border: 1px solid var(--border); color: var(--text); padding: 8px 14px; border-radius: 8px; cursor: pointer; font-size: 13px; }
  .tab.active { background: var(--accent); border-color: var(--accent); color: #fff; font-weight: 600; }
  .panel { display: none; }
  .panel.active { display: block; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 10px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; user-select: none; }
  .bar-bg { background: #262b38; height: 8px; border-radius: 99px; overflow: hidden; margin-top: 6px; }
  .bar-fill { height: 100%; background: var(--accent); }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 99px; font-size: 11px; font-weight: 600; }
  .b-High { background: rgba(231,76,60,.18); color: #ff7675; }
  .b-Medium { background: rgba(241,196,15,.18); color: #ffe066; }
  .b-Low { background: rgba(79,140,255,.18); color: #8ab4ff; }
  .b-OK { background: rgba(46,204,113,.18); color: #6ee7b7; }
  input.search { width: 100%; max-width: 340px; padding: 8px 12px; border-radius: 8px; border: 1px solid var(--border); background: #0f1117; color: var(--text); margin-bottom: 12px; }
  .insight { border-left: 3px solid var(--accent); padding: 10px 14px; background: rgba(255,255,255,.02); border-radius: 6px; margin-bottom: 10px; }
  .insight.High { border-color: var(--high); }
  .insight.Medium { border-color: var(--warn); }
  .insight.OK { border-color: var(--ok); }
  .fix-box { margin-top: 6px; font-size: 12px; font-family: Consolas, monospace; background: #0f1117; border: 1px solid var(--border); padding: 6px 10px; border-radius: 6px; color: #c7d2fe; }
  details.card > summary { cursor: pointer; font-size: 16px; font-weight: 700; list-style: none; display: flex; justify-content: space-between; align-items: center; user-select: none; }
  details.card > summary::-webkit-details-marker { display: none; }
  details.card > summary::after { content: "+"; color: var(--muted); font-size: 18px; font-weight: 400; }
  details.card[open] > summary::after { content: "-"; }
  details.card[open] > summary { margin-bottom: 12px; }
  
  th.sortable { cursor: pointer; position: relative; padding-right: 20px; }
  th.sortable:hover { color: var(--text); }
  th.sortable::after { content: "\2195"; position: absolute; right: 6px; opacity: 0.4; font-size: 11px; }
  th.sortable.asc::after { content: "\2191"; opacity: 1; color: var(--accent); }
  th.sortable.desc::after { content: "\2193"; opacity: 1; color: var(--accent); }
  .copy-row { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
  .copy-btn { background: #1e2433; border: 1px solid var(--border); color: var(--text); padding: 3px 8px; border-radius: 5px; font-size: 11px; cursor: pointer; white-space: nowrap; font-family: inherit; }
  .copy-btn:hover { background: var(--accent); border-color: var(--accent); color: #fff; }
  .delta { font-size: 11px; margin-left: 6px; padding: 1px 6px; border-radius: 99px; background: rgba(255,255,255,.06); color: var(--muted); }
  .delta.good { color: #6ee7b7; background: rgba(46,204,113,.15); }
  .delta.bad  { color: #ff7675; background: rgba(231,76,60,.15); }
  .score-box { display: flex; align-items: center; gap: 12px; background: var(--card); border: 1px solid var(--border); padding: 8px 14px; border-radius: 10px; }
  .score-num { font-size: 26px; font-weight: 800; line-height: 1; }
  .score-num.ok   { color: var(--ok); }
  .score-num.warn { color: var(--warn); }
  .score-num.high { color: var(--high); }
  .chart-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 14px; margin-bottom: 14px; }
  .donut-wrap { display: flex; align-items: center; gap: 18px; flex-wrap: wrap; }
  .legend-item { display: flex; align-items: center; gap: 8px; font-size: 13px; margin-bottom: 6px; }
  .legend-dot { width: 10px; height: 10px; border-radius: 3px; flex-shrink: 0; }
  
 body.light {
    --bg: #f4f6fa; --card: #ffffff; --border: #dce2ec; --text: #1c2230;
    --muted: #5a6578; --accent: #2563eb; --ok: #16a34a; --warn: #d97706; --high: #dc2626;
  }
  body.light .fix-box, body.light input.search, body.light .copy-btn { background: #f8fafc; color: #1e293b; }
  body.light .bar-bg { background: #e2e8f0; }
  .hdr-actions { display: flex; gap: 8px; align-items: center; }

  @media print {
    :root, body.light {
      --bg: #ffffff; --card: #ffffff; --border: #d0d7de; --text: #111827;
      --muted: #4b5563; --accent: #2563eb; --ok: #16a34a; --warn: #d97706; --high: #dc2626;
    }
    body { padding: 0; background: #fff; color: #111827; }
    .tabs, .hdr-actions, .copy-btn, input.search, #cleanupLauncher { display: none !important; }
    .panel { display: block !important; page-break-inside: auto; margin-bottom: 18px; }
    .panel::before { content: attr(data-print-title); display: block; font-size: 16px; font-weight: 700; margin: 16px 0 8px; border-bottom: 2px solid #d0d7de; padding-bottom: 4px; }
    .card, details.card { break-inside: avoid; border: 1px solid #d0d7de; margin-bottom: 10px; }
    details.card > * { display: block; }
    details.card > summary::after { content: ""; }
    .fix-box { background: #f8fafc; color: #111827; }
    table { font-size: 11px; }
    th, td { padding: 6px 8px; }
  }

</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1 id="pcTitle">System Audit</h1>
      <div class="sub" id="pcSub"></div>
    </div>
    <div style="display:flex;align-items:center;gap:14px;flex-wrap:wrap;">
      <div class="score-box" id="healthScoreBox"></div>
      <div>
        <div class="sub" id="genDate" style="margin-bottom:6px;text-align:right;"></div>
        <div class="hdr-actions">
          <button class="copy-btn" style="padding:5px 10px;" onclick="toggleTheme()" id="themeBtn">Light Mode</button>
          <button class="copy-btn" style="padding:5px 10px;background:var(--accent);border-color:var(--accent);color:#fff;font-weight:600;" onclick="printReport()">Print / Save PDF</button>
        </div>
      </div>
    </div>
  </header>

  <div class="grid" id="kpis"></div>

  <div class="tabs">
    <button class="tab active" onclick="showTab('insights', this)">Insights &amp; Cleanup</button>
    <button class="tab" onclick="showTab('vulns', this)">Vulnerabilities &amp; Fixes</button>
    <button class="tab" onclick="showTab('upgrades', this)">Hardware Upgrades</button>
    <button class="tab" onclick="showTab('storage', this)">Storage</button>
    <button class="tab" onclick="showTab('hardware', this)">Hardware</button>
    <button class="tab" onclick="showTab('software', this)">Software</button>
    <button class="tab" onclick="showTab('startup', this)">Startup Apps</button>
    <button class="tab" onclick="showTab('network', this)">Network</button>
    <button class="tab" onclick="showTab('events', this)">Reliability</button>
  </div>

  <div id="insights" class="panel active" data-print-title="Insights & Cleanup">
    <div class="card" id="cleanupLauncher" style="margin-bottom:14px;"></div>
    <div class="card" id="insightList"></div>
  </div>

  <div id="vulns" class="panel" data-print-title="Vulnerabilities & Fixes">
    <div class="card">
      <h3>Security Checks &amp; Suggested Fixes</h3>
      <div id="vulnList"></div>
    </div>
  </div>

  <div id="upgrades" class="panel" data-print-title="Hardware Upgrades">
    <div class="grid" id="upgradeSummary"></div>
    <div class="card">
      <h3>Upgrade Opportunities</h3>
      <div id="upgradeList"></div>
    </div>
  </div>

  <div id="storage" class="panel" data-print-title="Storage & Disk Usage">
    <div class="chart-grid">
      <div class="card">
        <h3>Drive Space Breakdown</h3>
        <div id="driveDonut"></div>
      </div>
      <div class="card">
        <h3>Reclaimable Space Breakdown</h3>
        <div id="reclaimChart"></div>
      </div>
    </div>
    <div class="card" style="margin-bottom:14px;"><h3>Drives</h3><div id="driveList"></div></div>
    <div class="grid">
      <div class="card"><h3>Reclaimable Space</h3><table id="reclaimTable"></table></div>
      <div class="card"><h3>User Profile Folders</h3><table id="folderTable"></table></div>
    </div>
    <div class="card" style="margin-top:14px;">
      <h3>Top 20 Largest Files (User Folders)</h3>
      <table id="largeFilesTable"></table>
    </div>
    <div class="card" style="margin-top:14px;">
      <h3>Hidden System Files &amp; Browser Caches</h3>
      <table id="hiddenHogsTable"></table>
      <details class="card" style="margin-top:14px;">
      <summary><span>Duplicate Files (Opt-In: -FindDuplicates)</span><span class="sub" id="dupCount"></span></summary>
      <table id="dupTable"></table>
    </details>
    </div>
  </div>

  <div id="hardware" class="panel" data-print-title="Hardware & Processes">
    <div class="card" id="hwList"></div>
    <div class="card" style="margin-top:14px;"><h3>Physical Disks</h3><table id="diskTable"></table></div>
    <details class="card" open style="margin-top:14px;">
      <summary><span>Top 10 Processes by RAM</span><span class="sub" id="topRamCount"></span></summary>
      <table id="topRamTable"></table>
    </details>
    <details class="card" style="margin-top:14px;">
      <summary><span>Top 10 Processes by CPU Time</span><span class="sub" id="topCpuCount"></span></summary>
      <table id="topCpuTable"></table>
    </details>
    </div>
  <div id="network" class="panel" data-print-title="Network Diagnostics">
    <div class="grid" id="netSummary"></div>
    <div class="card" style="margin-bottom:14px;">
      <h3>Network Insights</h3>
      <div id="netInsightList"></div>
    </div>
    <div class="card" style="margin-bottom:14px;">
      <h3>Network Adapters &amp; Packet Errors</h3>
      <table id="netAdapterTable"></table>
    </div>
    <div class="card">
      <h3>Listening TCP Ports &amp; Owning Processes</h3>
      <table id="portTable"></table>
    </div>
  </div>

<div id="events" class="panel" data-print-title="Reliability & Event Logs">
    <div class="grid" id="evSummary"></div>
    <div class="card" style="margin-bottom:14px;">
      <h3>Reliability Insights (Last 7 Days)</h3>
      <div id="evInsightList"></div>
    </div>
    <div class="card" style="margin-bottom:14px;">
      <h3>Top Crashing / Hanging Apps</h3>
      <table id="evAppTable"></table>
    </div>
    <div class="card">
      <h3>Recent System Errors &amp; Hardware Warnings</h3>
      <table id="evSysTable"></table>
    </div>
  </div>

  <div id="software" class="panel" data-print-title="Software & Updates">
    <details class="card" open style="margin-bottom:14px;">
      <summary><span>Outdated Software (via winget)</span><span class="sub" id="outdatedCount"></span></summary>
      <table id="outdatedTable"></table>
    </details>
    <details class="card">
      <summary><span>Installed Software</span><span class="sub" id="swCount"></span></summary>
      <input class="search" id="swSearch" placeholder="Filter software by name or publisher..." oninput="renderSoftware()" />
      <table id="swTable"></table>
    </details>
  </div>

  <div id="startup" class="panel" data-print-title="Startup Apps & Scheduled Tasks">
    <details class="card" open style="margin-bottom:14px;">
      <summary><span>Registry Startup Apps (Enabled)</span><span class="sub" id="startupCount"></span></summary>
      <table id="startupTable"></table>
    </details>
    <details class="card" open>
      <summary><span>Non-Microsoft Scheduled Tasks (Enabled)</span><span class="sub" id="taskCount"></span></summary>
      <table id="taskTable"></table>
    </details>
  </div>
</div>

<script>
const DATA = __JSON_PAYLOAD__;
const toArr = v => Array.isArray(v) ? v : (v ? [v] : []);
const esc = s => String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');

function copyCmd(btn, text) {
  navigator.clipboard.writeText(text).then(() => {
    const orig = btn.textContent;
    btn.textContent = 'Copied!';
    setTimeout(() => { btn.textContent = orig; }, 1400);
  });
}

const isLive = Boolean(DATA.ServerMode);
async function callApi(endpoint, body, btn) {
  const orig = btn.textContent;
  btn.disabled = true;
  btn.textContent = 'Working...';
  try {
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Audit-Token': DATA.ApiToken },
      body: JSON.stringify(body || {})
    });
    const data = await res.json();
    btn.textContent = data.ok ? 'Done!' : 'Failed';
    if (!data.ok && data.message) alert(data.message);
  } catch (err) {
    btn.textContent = 'Error';
    alert('Could not reach local server. Is SystemAudit.ps1 -Serve still running?');
  }
  setTimeout(() => { btn.textContent = orig; btn.disabled = false; }, 2500);
}

const insights = toArr(DATA.Insights);
const vulns    = toArr(DATA.Vulns);
const upgrades = toArr(DATA.Upgrades);
const drives   = toArr(DATA.Drives);
const disks    = toArr(DATA.PhysicalDisks);
const reclaim  = toArr(DATA.Reclaim);
const folders  = toArr(DATA.ProfileFolders);
const gpus     = toArr(DATA.GPUs);
const sticks   = toArr(DATA.RAM && DATA.RAM.Sticks);
const software = toArr(DATA.Software);
const startups = toArr(DATA.Startups);
const bat      = DATA.Battery || null;
const largeFiles = toArr(DATA.LargeFiles);
const hiddenHogs = toArr(DATA.HiddenHogs);
const outdated = toArr(DATA.OutdatedApps);
const topRamProcs = toArr(DATA.TopRamProcs);
const topCpuProcs = toArr(DATA.TopCpuProcs);
const schedTasks = toArr(DATA.ScheduledTasks);
const duplicates = toArr(DATA.Duplicates);

const vulnIssues = vulns.filter(v => v.Severity !== 'OK').length;

document.getElementById('pcTitle').innerHTML = `${esc(DATA.ComputerName)} &mdash; System Audit`;
document.getElementById('pcSub').innerHTML   = `${esc(DATA.Model)} &bull; ${esc(DATA.OS)}`;
document.getElementById('genDate').textContent = `Generated: ${DATA.Generated}`;

const prev = DATA.Previous || null;
function fmtDelta(curr, old, unit, lowerIsBetter) {
  if (!prev || old == null) return '';
  const diff = +(curr - old).toFixed(2);
  if (diff === 0) return '<span class="delta">0' + unit + '</span>';
  const sign = diff > 0 ? '+' : '';
  const cls = (diff < 0) === lowerIsBetter ? 'good' : 'bad';
  return `<span class="delta ${cls}" title="vs ${esc(prev.Date)}">${sign}${diff}${unit}</span>`;
}

document.getElementById('kpis').innerHTML = `
  <div class="card"><div class="label">RAM Usage</div><div class="kpi">${DATA.RAM.Pct}%${fmtDelta(DATA.RAM.Pct, prev && prev.RamPct, '%', true)}</div><div class="sub">${DATA.RAM.UsedGB} / ${DATA.RAM.TotalGB} GB (${DATA.RAM.UsedSlots}/${DATA.RAM.TotalSlots} slots)</div></div>
  <div class="card"><div class="label">Reclaimable Space</div><div class="kpi">${DATA.TotalReclaimGB} GB${fmtDelta(DATA.TotalReclaimGB, prev && prev.TotalReclaimGB, ' GB', true)}</div><div class="sub">Temp, cache, bin &amp; old downloads</div></div>
  <div class="card"><div class="label">Security Findings</div><div class="kpi">${vulnIssues}${fmtDelta(vulnIssues, prev && prev.VulnCount, '', true)}</div><div class="sub">${vulns.filter(v => v.Severity === 'High').length} high priority</div></div>
  <div class="card"><div class="label">Installed Apps</div><div class="kpi">${software.length}${fmtDelta(software.length, prev && prev.AppCount, '', false)}</div><div class="sub">${startups.length} startup entries &bull; ${DATA.UptimeDays}d uptime</div></div>
`;

// Overall Health Score
const hs = DATA.HealthScore != null ? DATA.HealthScore : 0;
const hsCls = hs >= 80 ? 'ok' : hs >= 60 ? 'warn' : 'high';
document.getElementById('healthScoreBox').innerHTML = `
  <div class="score-num ${hsCls}">${hs}</div>
  <div>
    <div class="label" style="font-size:10px;">Health Score (Grade ${esc(DATA.HealthGrade || '-')})${fmtDelta(hs, prev && prev.HealthScore, '', false)}</div>
    <div class="sub" style="font-size:11px;">out of 100</div>
  </div>
`;

function showTab(id, el) {
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.getElementById(id).classList.add('active');
  el.classList.add('active');
}

// Theme Toggle (persists in localStorage)
function toggleTheme() {
  const isLight = document.body.classList.toggle('light');
  document.getElementById('themeBtn').textContent = isLight ? 'Dark Mode' : 'Light Mode';
  try { localStorage.setItem('sysaudit_theme', isLight ? 'light' : 'dark'); } catch {}
}
try {
  if (localStorage.getItem('sysaudit_theme') === 'light') {
    document.body.classList.add('light');
    document.getElementById('themeBtn').textContent = 'Dark Mode';
  }
} catch {}

// Temporarily open all collapsed <details> while printing so nothing is hidden in the PDF
function printReport() {
  const allDetails = Array.from(document.querySelectorAll('details'));
  const wasClosed = allDetails.filter(d => !d.open);
  wasClosed.forEach(d => { d.open = true; });
  window.print();
  setTimeout(() => { wasClosed.forEach(d => { d.open = false; }); }, 500);
}

// Cleanup Launcher
const scriptPath = DATA.ScriptPath || 'SystemAudit.ps1';
const cleanupCmd = `powershell -ExecutionPolicy Bypass -File "${scriptPath}" -Cleanup`;
document.getElementById('cleanupLauncher').innerHTML = isLive
  ? `<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;">
      <div>
        <strong style="font-size:15px;">Live Safe Cleanup &amp; Server Controls</strong>
        <div class="sub" style="margin-top:2px;">Local server active. Click a button to clean safely (locked files are skipped automatically).</div>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <button class="copy-btn" style="padding:7px 12px;background:var(--accent);border-color:var(--accent);color:#fff;font-weight:600;" onclick="callApi('/api/cleanup',{target:'all'},this)">Clean All Safe Targets</button>
        <button class="copy-btn" style="padding:7px 12px;" onclick="callApi('/api/cleanup',{target:'userTemp'},this)">User Temp</button>
        <button class="copy-btn" style="padding:7px 12px;" onclick="callApi('/api/cleanup',{target:'wuCache'},this)">WU Cache</button>
        <button class="copy-btn" style="padding:7px 12px;" onclick="callApi('/api/cleanup',{target:'recycle'},this)">Recycle Bin</button>
        <button class="copy-btn" style="padding:7px 12px;border-color:var(--high);color:#ff7675;" onclick="callApi('/api/shutdown',{},this)">Stop Server</button>
      </div>
    </div>`
  : `<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;">
      <div>
        <strong style="font-size:15px;">Interactive Safe Cleanup</strong>
        <div class="sub" style="margin-top:2px;">Static mode. Run with <code>-Serve</code> for live buttons, or copy this command into <strong>PowerShell (Admin)</strong>.</div>
      </div>
      <button class="copy-btn" style="padding:8px 14px;font-size:13px;background:var(--accent);border-color:var(--accent);color:#fff;font-weight:600;" onclick="copyCmd(this, ${JSON.stringify(cleanupCmd).replace(/"/g, '&quot;')})">Copy Cleanup Command</button>
    </div>
    <div class="fix-box" style="margin-top:10px;">${esc(cleanupCmd)}</div>`;

// Insights
document.getElementById('insightList').innerHTML = insights.map(i => `
  <div class="insight ${esc(i.Severity)}">
    <div><span class="badge b-${esc(i.Severity)}">${esc(i.Severity)}</span> <strong>${esc(i.Title)}</strong> <span class="sub">(${esc(i.Category)})</span></div>
    <div class="sub" style="margin-top:4px;">${esc(i.Detail)}</div>
    <div style="margin-top:4px;font-size:13px;">&rarr; <em>${esc(i.Action)}</em></div>
  </div>
`).join('');

// Vulnerabilities & Fixes
document.getElementById('vulnList').innerHTML = vulns.map(v => `
  <div class="insight ${esc(v.Severity)}">
    <div><span class="badge b-${esc(v.Severity)}">${esc(v.Severity)}</span> <strong>${esc(v.Title)}</strong> <span class="sub">(${esc(v.Category)})</span></div>
    <div class="sub" style="margin-top:4px;">${esc(v.Detail)}</div>
    <div class="fix-box copy-row"><span>Fix: ${esc(v.Fix)}</span><button class="copy-btn" onclick="copyCmd(this, ${JSON.stringify(v.Fix).replace(/"/g, '&quot;')})">Copy</button></div>
  </div>
`).join('');

// Hardware Upgrades
document.getElementById('upgradeSummary').innerHTML = `
  <div class="card"><div class="label">RAM Slots Used</div><div class="kpi">${DATA.RAM.UsedSlots} / ${DATA.RAM.TotalSlots}</div><div class="sub">${DATA.RAM.OpenSlots} open slot(s)</div></div>
  <div class="card"><div class="label">Max Supported RAM</div><div class="kpi">${DATA.RAM.MaxGB > 0 ? DATA.RAM.MaxGB + ' GB' : 'N/A'}</div><div class="sub">${DATA.RAM.TotalGB} GB currently installed</div></div>
  <div class="card"><div class="label">Physical Disks</div><div class="kpi">${disks.length}</div><div class="sub">${disks.filter(d => d.MediaType === 'SSD').length} SSD &bull; ${disks.filter(d => d.MediaType === 'HDD').length} HDD</div></div>
`;

document.getElementById('upgradeList').innerHTML = upgrades.map(u => `
  <div class="insight ${esc(u.Priority)}">
    <div><span class="badge b-${esc(u.Priority)}">${esc(u.Priority)}</span> <strong>${esc(u.Title)}</strong> <span class="sub">(${esc(u.Component)})</span></div>
    <div class="sub" style="margin-top:4px;">Current: ${esc(u.CurrentState)}</div>
    <div style="margin-top:4px;font-size:13px;">&rarr; ${esc(u.Recommendation)}</div>
  </div>
`).join('');

// Offline SVG Charts: Drive Space Donut + Reclaimable Bars
(function renderStorageCharts() {
  const driveEl = document.getElementById('driveDonut');
  if (driveEl && drives.length) {
    const totalUsed = drives.reduce((s, d) => s + (d.UsedGB || 0), 0);
    const totalFree = drives.reduce((s, d) => s + (d.FreeGB || 0), 0);
    const totalSize = totalUsed + totalFree || 1;
    const usedPct   = Math.round((totalUsed / totalSize) * 100);
    const r = 42, circ = 2 * Math.PI * r;
    const usedDash = (usedPct / 100) * circ;
    const usedColor = usedPct >= 85 ? 'var(--high)' : usedPct >= 70 ? 'var(--warn)' : 'var(--accent)';

    driveEl.innerHTML = `
      <div class="donut-wrap">
        <svg width="110" height="110" viewBox="0 0 110 110">
          <circle cx="55" cy="55" r="${r}" fill="none" stroke="#262b38" stroke-width="14" />
          <circle cx="55" cy="55" r="${r}" fill="none" stroke="${usedColor}" stroke-width="14"
            stroke-dasharray="${usedDash.toFixed(1)} ${circ.toFixed(1)}"
            transform="rotate(-90 55 55)" stroke-linecap="round" />
          <text x="55" y="59" text-anchor="middle" fill="var(--text)" font-size="16" font-weight="700">${usedPct}%</text>
        </svg>
        <div>
          <div class="legend-item"><span class="legend-dot" style="background:${usedColor};"></span><span>Used: <strong>${totalUsed.toFixed(1)} GB</strong></span></div>
          <div class="legend-item"><span class="legend-dot" style="background:#262b38;"></span><span>Free: <strong>${totalFree.toFixed(1)} GB</strong></span></div>
          <div class="sub" style="margin-top:4px;">Total across ${drives.length} drive${drives.length === 1 ? '' : 's'}: ${totalSize.toFixed(1)} GB</div>
        </div>
      </div>`;
  }

  const recEl = document.getElementById('reclaimChart');
  if (recEl && reclaim.length) {
    const sorted = [...reclaim].sort((a, b) => (b.SizeMB || 0) - (a.SizeMB || 0));
    const maxMB = Math.max(...sorted.map(x => x.SizeMB || 0), 1);
    const barH = 16, gap = 10, labelW = 175, chartW = 220;
    const svgH = sorted.length * (barH + gap);

    const bars = sorted.map((item, idx) => {
      const y = idx * (barH + gap);
      const w = Math.max(item.SizeMB > 0 ? 3 : 0, Math.round((item.SizeMB / maxMB) * chartW));
      const shortName = item.Item.length > 26 ? item.Item.slice(0, 25) + '…' : item.Item;
      const val = item.SizeMB >= 1024 ? `${(item.SizeMB / 1024).toFixed(2)} GB` : `${item.SizeMB} MB`;
      return `
        <text x="0" y="${y + 12}" fill="var(--muted)" font-size="11">${esc(shortName)}</text>
        <rect x="${labelW}" y="${y}" width="${chartW}" height="${barH}" rx="4" fill="#262b38" />
        <rect x="${labelW}" y="${y}" width="${w}" height="${barH}" rx="4" fill="var(--accent)" />
        <text x="${labelW + chartW + 8}" y="${y + 12}" fill="var(--text)" font-size="11" font-weight="600">${val}</text>`;
    }).join('');

    recEl.innerHTML = `<svg width="100%" viewBox="0 0 ${labelW + chartW + 65} ${svgH}" style="max-width:460px;">${bars}</svg>`;
  }
})();

// Drives
document.getElementById('driveList').innerHTML = drives.map(d => {
  const color = d.UsedPct >= 85 ? 'var(--high)' : d.UsedPct >= 70 ? 'var(--warn)' : 'var(--ok)';
  return `<div style="margin-bottom:14px;">
    <div style="display:flex;justify-content:space-between;font-size:13px;">
      <strong>${esc(d.Drive)} ${esc(d.Label || '')}</strong>
      <span>${d.UsedGB} GB used / ${d.SizeGB} GB (${d.FreeGB} GB free &mdash; ${d.UsedPct}%)</span>
    </div>
    <div class="bar-bg"><div class="bar-fill" style="width:${d.UsedPct}%;background:${color};"></div></div>
  </div>`;
}).join('');

// Reclaim & Folders
document.getElementById('reclaimTable').innerHTML =
  '<tr><th>Location</th><th>Size (MB)</th></tr>' +
  reclaim.map(r => `<tr><td>${esc(r.Item)}</td><td>${r.SizeMB}</td></tr>`).join('');

document.getElementById('folderTable').innerHTML =
  '<tr><th>Folder</th><th>Size (GB)</th></tr>' +
  folders.map(f => `<tr><td>${esc(f.Folder)}</td><td>${f.SizeGB}</td></tr>`).join('');

document.getElementById('largeFilesTable').innerHTML = largeFiles.length
  ? '<tr><th>File</th><th>Folder</th><th>Size</th><th>Modified</th></tr>' +
    largeFiles.map(f => {
      const sz = f.SizeGB >= 1 ? `${f.SizeGB} GB` : `${f.SizeMB} MB`;
      return `<tr>
        <td><strong>${esc(f.Name)}</strong></td>
        <td style="font-size:12px;color:var(--muted);">${esc(f.Folder)}</td>
        <td style="white-space:nowrap;">${sz}</td>
        <td style="white-space:nowrap;">${esc(f.Modified)}</td>
      </tr>`;
    }).join('')
  : '<tr><td class="sub">No files found in user profile folders.</td></tr>';

  document.getElementById('hiddenHogsTable').innerHTML = hiddenHogs.length
  ? '<tr><th>Item</th><th>Type</th><th>Size</th><th>Notes</th></tr>' +
    hiddenHogs.map(h => {
      const sz = h.SizeMB >= 1024 ? `${(h.SizeMB / 1024).toFixed(2)} GB` : `${h.SizeMB} MB`;
      return `<tr>
        <td><strong>${esc(h.Item)}</strong></td>
        <td>${esc(h.Type)}</td>
        <td style="white-space:nowrap;">${sz}</td>
        <td style="font-size:12px;color:var(--muted);">${esc(h.Note)}</td>
      </tr>`;
    }).join('')
  : '<tr><td class="sub">No hidden system files or browser caches detected.</td></tr>';

  // Duplicate Files
const dupEnabled = Boolean(DATA.DuplicatesEnabled);
document.getElementById('dupCount').textContent = dupEnabled
  ? `${duplicates.length} group${duplicates.length === 1 ? '' : 's'}`
  : 'Not run';
document.getElementById('dupTable').innerHTML = !dupEnabled
  ? '<tr><td class="sub">Skipped for speed. Run with <code>-FindDuplicates</code> to scan user folders for identical files (&ge; 1 MB).</td></tr>'
  : duplicates.length
    ? '<tr><th>File</th><th>Copies</th><th>Each (MB)</th><th>Wasted (MB)</th><th>Locations</th></tr>' +
      duplicates.map(d => `<tr>
        <td><strong>${esc(d.Name)}</strong></td>
        <td>${d.Copies}</td>
        <td>${d.SizeMB}</td>
        <td><strong>${d.WastedMB}</strong></td>
        <td style="font-size:11px;color:var(--muted);">${d.Paths.split(' | ').map(esc).join('<br>')}</td>
      </tr>`).join('')
    : '<tr><td class="sub">No duplicate files (&ge; 1 MB) found in user profile folders.</td></tr>';

// Hardware
document.getElementById('hwList').innerHTML = `
  <table>
    <tr><th>CPU</th><td>${esc(DATA.CPU)} (${esc(DATA.Cores)})</td></tr>
    <tr><th>BIOS</th><td>${esc(DATA.BIOS)}</td></tr>
    <tr><th>Power Plan</th><td>${esc(DATA.PowerPlan)}</td></tr>
    <tr><th>GPUs</th><td>${gpus.map(g => `${esc(g.Name)} (VRAM: ${esc(g.VRAM_GB)} GB, Driver: ${esc(g.Driver)})`).join('<br>')}</td></tr>
    <tr><th>RAM Modules (${DATA.RAM.UsedSlots}/${DATA.RAM.TotalSlots} slots)</th><td>${sticks.map(s => `${esc(s.Slot)}: ${s.SizeGB} GB @ ${s.SpeedMHz} MHz (${esc(s.Maker)})`).join('<br>')}</td></tr>
    <tr><th>Battery</th><td>${bat ? `${esc(bat.Name)} (${esc(bat.Chemistry)}) &mdash; <strong>${bat.HealthPct}% health</strong> (${bat.Full_mWh.toLocaleString()} / ${bat.Design_mWh.toLocaleString()} mWh, ${bat.WearPct}% wear${bat.CycleCount != null ? ', ' + bat.CycleCount + ' cycles' : ''})` : 'Desktop / No battery detected'}</td></tr>
  </table>
`;

document.getElementById('diskTable').innerHTML =
  '<tr><th>Model</th><th>Type</th><th>Bus</th><th>Size (GB)</th><th>Health</th><th>Temp</th><th>Wear</th><th>Power-On</th><th>Uncorrected R/W Err</th></tr>' +
  disks.map(d => {
    const temp = d.TempC != null ? `${d.TempC}&deg;C` : 'N/A';
    const wear = d.WearPct != null ? `${d.WearPct}%` : 'N/A';
    const hrs  = d.PowerOnHours != null ? `${d.PowerOnHours.toLocaleString()} h` : 'N/A';
    const err  = (d.ReadErrors != null || d.WriteErrors != null)
      ? `${d.ReadErrors != null ? d.ReadErrors : 0} / ${d.WriteErrors != null ? d.WriteErrors : 0}`
      : 'N/A';
    return `<tr>
      <td>${esc(d.Name)}</td>
      <td>${esc(d.MediaType)}</td>
      <td>${esc(d.BusType)}</td>
      <td>${d.SizeGB}</td>
      <td>${esc(d.Health)}</td>
      <td>${temp}</td>
      <td>${wear}</td>
      <td>${hrs}</td>
      <td>${err}</td>
    </tr>`;
  }).join('');

// Top Running Processes
document.getElementById('topRamCount').textContent = `${topRamProcs.length} processes`;
document.getElementById('topRamTable').innerHTML = topRamProcs.length
  ? '<tr><th>Process</th><th>PID</th><th>RAM (MB)</th><th>CPU (s)</th><th>Path</th></tr>' +
    topRamProcs.map(p => `<tr>
      <td><strong>${esc(p.Name)}</strong></td>
      <td>${p.PID}</td>
      <td>${p.RAMMB}</td>
      <td>${p.CPUSec}</td>
      <td style="font-size:12px;color:var(--muted);">${esc(p.Path)}</td>
    </tr>`).join('')
  : '<tr><td class="sub">No process data collected.</td></tr>';

document.getElementById('topCpuCount').textContent = `${topCpuProcs.length} processes`;
document.getElementById('topCpuTable').innerHTML = topCpuProcs.length
  ? '<tr><th>Process</th><th>PID</th><th>CPU (s)</th><th>RAM (MB)</th><th>Path</th></tr>' +
    topCpuProcs.map(p => `<tr>
      <td><strong>${esc(p.Name)}</strong></td>
      <td>${p.PID}</td>
      <td>${p.CPUSec}</td>
      <td>${p.RAMMB}</td>
      <td style="font-size:12px;color:var(--muted);">${esc(p.Path)}</td>
    </tr>`).join('')
  : '<tr><td class="sub">No process data collected.</td></tr>';
  
// Network
const net = DATA.Network || {};
const netAdapters = toArr(net.Adapters);
const netInsights = toArr(net.Insights);
const netPorts    = toArr(net.ListeningPorts);
const wifi = net.Wifi || {};

document.getElementById('netSummary').innerHTML = `
  <div class="card"><div class="label">Local IP / Profile</div><div class="kpi">${esc(net.LocalIP || 'N/A')}</div><div class="sub">Profile: ${esc(net.Profile || 'Unknown')} &bull; GW: ${esc(net.Gateway || 'N/A')}</div></div>
  <div class="card"><div class="label">Latency (GW / 1.1.1.1)</div><div class="kpi">${net.GatewayPingMs != null ? net.GatewayPingMs : '--'} / ${net.InternetPingMs != null ? net.InternetPingMs : '--'} ms</div><div class="sub">3-ping average</div></div>
  <div class="card"><div class="label">Active DNS</div><div class="kpi" style="font-size:16px;">${esc(net.DNS || 'N/A')}</div><div class="sub">${wifi.Connected ? esc(wifi.SSID + ' (' + wifi.Band + ', ' + wifi.Signal + ')') : 'Wired / No active Wi-Fi'}</div></div>
`;

document.getElementById('netInsightList').innerHTML = netInsights.map(n => `
  <div class="insight ${esc(n.Severity)}">
    <div><span class="badge b-${esc(n.Severity)}">${esc(n.Severity)}</span> <strong>${esc(n.Title)}</strong> <span class="sub">(${esc(n.Category)})</span></div>
    <div class="sub" style="margin-top:4px;">${esc(n.Detail)}</div>
    <div style="margin-top:4px;font-size:13px;">&rarr; <em>${esc(n.Action)}</em></div>
  </div>
`).join('');

document.getElementById('netAdapterTable').innerHTML =
  '<tr><th>Name</th><th>Status</th><th>Speed</th><th>Type</th><th>Virtual</th><th>RX/TX Drops+Err</th></tr>' +
  netAdapters.map(a => `<tr><td>${esc(a.Name)}</td><td>${esc(a.Status)}</td><td>${esc(a.LinkSpeed)}</td><td>${esc(a.MediaType)}</td><td>${a.Virtual ? 'Yes' : 'No'}</td><td>${a.RxDropsErr} / ${a.TxDropsErr}</td></tr>`).join('');

document.getElementById('portTable').innerHTML =
  '<tr><th>Port</th><th>Bind Address</th><th>Process</th><th>PID</th></tr>' +
  netPorts.map(p => `<tr><td>${p.Port}</td><td>${esc(p.Address)}</td><td>${esc(p.Process)}</td><td>${p.PID}</td></tr>`).join('');

// Event Log & Reliability
const ev = DATA.Events || {};
const evInsights = toArr(ev.Insights);
const evApps     = toArr(ev.TopAppCrashes);
const evSys      = toArr(ev.RecentSystem);

document.getElementById('evSummary').innerHTML = `
  <div class="card"><div class="label">System Errors (7d)</div><div class="kpi">${ev.TotalSysErrors || 0}</div><div class="sub">Critical &amp; Error level</div></div>
  <div class="card"><div class="label">Shutdowns / BSODs</div><div class="kpi">${ev.UnexpectedShutdowns || 0} / ${ev.BSODs || 0}</div><div class="sub">Kernel-Power 41 / BugCheck</div></div>
  <div class="card"><div class="label">HW / Disk / GPU</div><div class="kpi">${ev.WHEAErrors || 0} / ${ev.DiskErrors || 0} / ${ev.GpuResets || 0}</div><div class="sub">WHEA &bull; Disk/NTFS &bull; Display</div></div>
  <div class="card"><div class="label">App Crashes (7d)</div><div class="kpi">${ev.AppCrashTotal || 0}</div><div class="sub">${evApps.length ? 'Top: ' + esc(evApps[0].App) : 'None recorded'}</div></div>
`;

document.getElementById('evInsightList').innerHTML = evInsights.map(e => `
  <div class="insight ${esc(e.Severity)}">
    <div><span class="badge b-${esc(e.Severity)}">${esc(e.Severity)}</span> <strong>${esc(e.Title)}</strong> <span class="sub">(${esc(e.Category)})</span></div>
    <div class="sub" style="margin-top:4px;">${esc(e.Detail)}</div>
    <div style="margin-top:4px;font-size:13px;">&rarr; <em>${esc(e.Action)}</em></div>
  </div>
`).join('');

document.getElementById('evAppTable').innerHTML = evApps.length
  ? '<tr><th>Application</th><th>Crashes / Hangs</th><th>Last Occurrence</th></tr>' +
    evApps.map(a => `<tr><td>${esc(a.App)}</td><td>${a.Count}</td><td>${esc(a.Last)}</td></tr>`).join('')
  : '<tr><td class="sub">No application crashes or hangs recorded in the last 7 days.</td></tr>';

document.getElementById('evSysTable').innerHTML = evSys.length
  ? '<tr><th>Time</th><th>Level</th><th>Source</th><th>ID</th><th>Message</th></tr>' +
    evSys.map(s => `<tr><td style="white-space:nowrap;">${esc(s.Time)}</td><td>${esc(s.Level)}</td><td>${esc(s.Source)}</td><td>${s.Id}</td><td>${esc(s.Message)}</td></tr>`).join('')
  : '<tr><td class="sub">No system errors or hardware warnings recorded in the last 7 days.</td></tr>';

// Outdated Software
document.getElementById('outdatedCount').textContent = `${outdated.length} app${outdated.length === 1 ? '' : 's'}`;
document.getElementById('outdatedTable').innerHTML = outdated.length
  ? '<tr><th>Application</th><th>Current</th><th>Available</th><th>Upgrade Command</th></tr>' +
    outdated.map(o => `<tr>
      <td><strong>${esc(o.Name)}</strong></td>
      <td>${esc(o.Current)}</td>
      <td>${esc(o.Available)}</td>
      <td style="font-family:Consolas,monospace;font-size:12px;">
        <div class="copy-row">
          <span>${esc(o.Command)}</span>
          <div style="display:flex;gap:6px;">
            ${isLive ? `<button class="copy-btn" style="background:var(--accent);border-color:var(--accent);color:#fff;font-weight:600;" onclick="callApi('/api/upgrade',{id:${JSON.stringify(o.Id).replace(/"/g,'&quot;')}},this)">Update</button>` : ''}
            <button class="copy-btn" onclick="copyCmd(this, ${JSON.stringify(o.Command).replace(/"/g, '&quot;')})">Copy</button>
          </div>
        </div>
      </td>
    </tr>`).join('')
  : '<tr><td class="sub">No outdated packages reported by winget (or winget timed out / is unavailable).</td></tr>';

// Software
function renderSoftware() {
  const q = document.getElementById('swSearch').value.toLowerCase();
  const rows = software.filter(s =>
    (s.Name || '').toLowerCase().includes(q) || (s.Publisher || '').toLowerCase().includes(q)
  );
  document.getElementById('swCount').textContent = `${rows.length} of ${software.length} apps`;
  document.getElementById('swTable').innerHTML =
    '<tr><th>Name</th><th>Publisher</th><th>Version</th><th>Size (MB)</th><th>Installed</th></tr>' +
    rows.map(s => `<tr><td>${esc(s.Name)}</td><td>${esc(s.Publisher || '')}</td><td>${esc(s.Version || '')}</td><td>${s.SizeMB || '-'}</td><td>${esc(s.InstallDate || '')}</td></tr>`).join('');
}
renderSoftware();

// Startups & Scheduled Tasks
document.getElementById('startupCount').textContent = `${startups.length} item${startups.length === 1 ? '' : 's'}`;
document.getElementById('startupTable').innerHTML =
  '<tr><th>Name</th><th>Scope</th><th>Command</th></tr>' +
  startups.map(s => `<tr><td>${esc(s.Name)}</td><td>${esc(s.Scope)}</td><td style="font-family:monospace;font-size:12px;">${esc(s.Command)}</td></tr>`).join('');

document.getElementById('taskCount').textContent = `${schedTasks.length} task${schedTasks.length === 1 ? '' : 's'}`;
document.getElementById('taskTable').innerHTML = schedTasks.length
  ? '<tr><th>Task Name</th><th>State</th><th>Last Run</th><th>Command</th></tr>' +
    schedTasks.map(t => `<tr>
      <td><strong>${esc(t.Name)}</strong><div class="sub" style="font-size:11px;">${esc(t.Path)}</div></td>
      <td>${esc(t.State)}</td>
      <td style="white-space:nowrap;">${esc(t.LastRun)}</td>
      <td style="font-family:Consolas,monospace;font-size:12px;">${esc(t.Command)}</td>
    </tr>`).join('')
  : '<tr><td class="sub">No enabled non-Microsoft scheduled tasks found.</td></tr>';

// Generic click-to-sort for data tables
function enableTableSorting(tableId) {
  const table = document.getElementById(tableId);
  if (!table) return;
  const headerRow = table.querySelector('tr');
  if (!headerRow) return;
  const headers = Array.from(headerRow.querySelectorAll('th'));
  headers.forEach((th, colIdx) => {
    th.classList.add('sortable');
    th.addEventListener('click', () => {
      const isAsc = !th.classList.contains('asc');
      headers.forEach(h => h.classList.remove('asc', 'desc'));
      th.classList.add(isAsc ? 'asc' : 'desc');

      const rows = Array.from(table.querySelectorAll('tr')).slice(1);
      rows.sort((a, b) => {
        const av = (a.children[colIdx]?.textContent || '').trim();
        const bv = (b.children[colIdx]?.textContent || '').trim();
        const an = parseFloat(av.replace(/[^0-9.-]/g, ''));
        const bn = parseFloat(bv.replace(/[^0-9.-]/g, ''));
        if (!isNaN(an) && !isNaN(bn) && /^[\d,.\s-]+(GB|MB|h|%|ms|°C|C)?$/i.test(av) && /^[\d,.\s-]+(GB|MB|h|%|ms|°C|C)?$/i.test(bv)) {
          return isAsc ? an - bn : bn - an;
        }
        return isAsc ? av.localeCompare(bv) : bv.localeCompare(av);
      });
      rows.forEach(r => table.appendChild(r));
    });
  });
}

['swTable', 'outdatedTable', 'startupTable', 'taskTable', 'netAdapterTable', 'portTable', 'largeFilesTable', 'hiddenHogsTable', 'dupTable', 'evAppTable', 'evSysTable', 'topRamTable', 'topCpuTable'].forEach(enableTableSorting);

</script>
</body>
</html>
'@

$reportPath = Join-Path $OutputDir "SystemAudit_Report.html"
$htmlTemplate.Replace('__JSON_PAYLOAD__', $payload) | Set-Content -Path $reportPath -Encoding UTF8

if ($KeepHistory) {
    $historyDir = Join-Path $OutputDir "History"
    if (-not (Test-Path $historyDir)) { New-Item -Path $historyDir -ItemType Directory -Force | Out-Null }
    $stamp = Get-Date -Format "yyyy-MM-dd_HHmm"
    $archivePath = Join-Path $historyDir "SystemAudit_$stamp.html"
    Copy-Item -Path $reportPath -Destination $archivePath -Force
    Write-Host "Archived copy saved to: $archivePath" -ForegroundColor Cyan
}

Write-Host "Report saved to: $reportPath" -ForegroundColor Green

if ($Serve) {
    $htmlContent = Get-Content -Path $reportPath -Raw -Encoding UTF8
    $prefix = "http://localhost:$Port/"
    $listener = New-Object System.Net.HttpListener
    $listener.Prefixes.Add($prefix)
    $listener.Start()

    Write-Host "`nLive dashboard running at $prefix" -ForegroundColor Green
    Write-Host "Click 'Stop Server' in the browser or press Ctrl+C here to exit." -ForegroundColor DarkGray
    Start-Process $prefix

    try {
        while ($listener.IsListening) {
            $ctx = $listener.GetContext()
            $req = $ctx.Request
            $res = $ctx.Response

            try {
                if ($req.HttpMethod -eq 'GET' -and ($req.Url.AbsolutePath -eq '/' -or $req.Url.AbsolutePath -eq '/index.html')) {
                    $buf = [System.Text.Encoding]::UTF8.GetBytes($htmlContent)
                    $res.ContentType = "text/html; charset=utf-8"
                    $res.ContentLength64 = $buf.Length
                    $res.OutputStream.Write($buf, 0, $buf.Length)
                    continue
                }

                # Authenticate POST API calls with per-session token
                if ($req.HttpMethod -eq 'POST') {
                    $tok = $req.Headers['X-Audit-Token']
                    if ($tok -ne $apiToken) {
                        $res.StatusCode = 403
                        $json = '{"ok":false,"message":"Invalid session token."}'
                    } else {
                        $reader = New-Object System.IO.StreamReader($req.InputStream, $req.ContentEncoding)
                        $body = $reader.ReadToEnd() | ConvertFrom-Json
                        $reader.Close()

                        switch ($req.Url.AbsolutePath) {
                            '/api/upgrade' {
                                $pkgId = [string]$body.id
                                if ($pkgId -notmatch '^[a-zA-Z0-9._\-]+$') {
                                    $json = '{"ok":false,"message":"Invalid package ID format."}'
                                } else {
                                    Write-Host "Upgrading $pkgId via winget..." -ForegroundColor Cyan
                                    $out = winget upgrade --id $pkgId --silent --accept-package-agreements --accept-source-agreements 2>&1
                                    if ($LASTEXITCODE -eq 0) {
                                        Write-Host "Updated $pkgId successfully." -ForegroundColor Green
                                        $json = (@{ ok = $true; message = "Updated $pkgId." } | ConvertTo-Json -Compress)
                                    } else {
                                        $msg = ($out | Select-Object -Last 3) -join " "
                                        $json = (@{ ok = $false; message = "winget exited with code $LASTEXITCODE. $msg" } | ConvertTo-Json -Compress)
                                    }
                                }
                            }
                            '/api/cleanup' {
                                $target = [string]$body.target
                                Write-Host "Running cleanup target: $target" -ForegroundColor Cyan
                                if ($target -in @('userTemp', 'all')) {
                                    Get-ChildItem -Path $env:TEMP -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
                                }
                                if ($target -in @('winTemp', 'all')) {
                                    Get-ChildItem -Path "C:\Windows\Temp" -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
                                }
                                if ($target -in @('wuCache', 'all')) {
                                    Stop-Service -Name wuauserv -Force -ErrorAction SilentlyContinue
                                    Get-ChildItem -Path "C:\Windows\SoftwareDistribution\Download" -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
                                    Start-Service -Name wuauserv -ErrorAction SilentlyContinue
                                }
                                if ($target -in @('recycle', 'all')) {
                                    Clear-RecycleBin -Force -ErrorAction SilentlyContinue
                                }
                                $json = (@{ ok = $true; message = "Cleanup complete." } | ConvertTo-Json -Compress)
                            }
                            '/api/shutdown' {
                                $json = '{"ok":true,"message":"Server stopping."}'
                                $buf = [System.Text.Encoding]::UTF8.GetBytes($json)
                                $res.ContentType = "application/json"
                                $res.ContentLength64 = $buf.Length
                                $res.OutputStream.Write($buf, 0, $buf.Length)
                                $res.Close()
                                Write-Host "Server stopped from browser." -ForegroundColor Yellow
                                break
                            }
                            default {
                                $res.StatusCode = 404
                                $json = '{"ok":false,"message":"Unknown endpoint."}'
                            }
                        }
                    }

                    $buf = [System.Text.Encoding]::UTF8.GetBytes($json)
                    $res.ContentType = "application/json"
                    $res.ContentLength64 = $buf.Length
                    $res.OutputStream.Write($buf, 0, $buf.Length)
                }
            } finally {
                if ($res.OutputStream.CanWrite) { $res.Close() }
            }
        }
    } finally {
        $listener.Stop()
        $listener.Close()
    }
} else {
    Start-Process $reportPath
}


# -- 10. OPTIONAL INTERACTIVE CLEANUP (-Cleanup) -------------------------------
if ($Cleanup) {
    Write-Host "`n--- Interactive Safe Cleanup ---" -ForegroundColor Yellow
    Write-Host "Locked/in-use files will be skipped automatically." -ForegroundColor DarkGray

    function Confirm-Step {
        param([string]$Message)
        $ans = Read-Host "$Message [y/N]"
        return ($ans -match '^(y|yes)$')
    }

    if ($userTempMB -gt 0 -and (Confirm-Step "Clear User Temp (%TEMP%, ~$userTempMB MB)?")) {
        Get-ChildItem -Path $env:TEMP -Force -ErrorAction SilentlyContinue |
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "User Temp cleaned." -ForegroundColor Green
    }

    if ($winTempMB -gt 0 -and (Confirm-Step "Clear Windows Temp (C:\Windows\Temp, ~$winTempMB MB)?")) {
        Get-ChildItem -Path "C:\Windows\Temp" -Force -ErrorAction SilentlyContinue |
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "Windows Temp cleaned." -ForegroundColor Green
    }

    if ($wuCacheMB -gt 0 -and (Confirm-Step "Clear Windows Update download cache (~$wuCacheMB MB)?")) {
        Stop-Service -Name wuauserv -Force -ErrorAction SilentlyContinue
        Get-ChildItem -Path "C:\Windows\SoftwareDistribution\Download" -Force -ErrorAction SilentlyContinue |
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        Start-Service -Name wuauserv -ErrorAction SilentlyContinue
        Write-Host "Windows Update cache cleaned." -ForegroundColor Green
    }

    if ($recycleMB -gt 0 -and (Confirm-Step "Empty Recycle Bin (~$recycleMB MB)?")) {
        Clear-RecycleBin -Force -ErrorAction SilentlyContinue
        Write-Host "Recycle Bin emptied." -ForegroundColor Green
    }

    Write-Host "Cleanup complete." -ForegroundColor Cyan
}

