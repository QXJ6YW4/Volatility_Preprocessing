<#
.SYNOPSIS
	Automatic memory processing script with MemProcFS fallback & Loki IOC scanning
.DESCRIPTION
	This script automates memory processing using Volatility3. If Volatility fails 
    (e.g., due to Windows 11 24H2/25H2 DTB translation errors), it automatically 
    fails over to mounting the image via MemProcFS, extracting process dumps, 
    hashing all files, and scanning extracted binaries using Loki.
.NOTES
	Name:		VolAutomation (Volatility Automation)
	Version:	0.6
	Date:		2026-08-12
	Author:		Arzan Elchidana
#>

param(
    [Parameter(Mandatory=$true)][string] $input_path,
    [Parameter(Mandatory=$true)][string] $output_folder,
    [Parameter(Mandatory=$false)][string] $hostname
)

# Tool paths
$tools_folder = "$PSScriptRoot\Volatility3"
$memprocfs_exe = "$PSScriptRoot\MemProcFS\MemProcFS.exe" 
$loki_dir	  =  "$PSScriptRoot\loki"
$loki_exe     = "$loki_dir\loki.exe"
$loki_upd     = "$loki_dir\loki-upgrader.exe"
$mount_drive  = "M"

# 1. Convert standard Windows path to the URI format required by Volatility
$vol_input_path = $input_path
if ($vol_input_path -match '^[a-zA-Z]:') {
    $vol_input_path = "/" + $vol_input_path.Replace('\', '/')
} elseif ($vol_input_path -match '^\\\\') {
    $vol_input_path = $vol_input_path.Substring(2).Replace('\', '/')
}

# ====================================================================
# 2. THE PRE-CHECK (Execute this BEFORE extracting the hostname)
# ====================================================================
Write-Host "[*] Testing memory image compatibility with Volatility (windows.info)..." -ForegroundColor Cyan
$infoOutput = & "${tools_folder}\vol.exe" -v --single-location "file://${vol_input_path}" windows.info 2>&1

#1. Check for specific fatal errors
$layerError  = $infoOutput | Select-String -Pattern "Unsatisfied requirement plugins.Info.kernel.layer_name"
$symbolError = $infoOutput | Select-String -Pattern "pdbconv.py"

#2. Check for positive confirmation that the plugin actually worked
$successCheck = $infoOutput | Select-String - Pattern "NTBuildLab"

# Store the failure state in a variable so we can use it multiple times
$volatility_failed = ($LASTEXITCODE -ne 0 -or [bool]$layerError -or [bool]$symbolError)

# ====================================================================
# 3. HOSTNAME EXTRACTION & FOLDER SETUP
# ====================================================================
if (-not ([bool]$hostname)) {
    if ($volatility_failed) {
        # Volatility is broken, we cannot safely extract the hostname.
        Write-Host "[!] Cannot extract hostname because Volatility failed. Using 'UNKNOWN_HOST'." -ForegroundColor Yellow
        $hostname = "UNKNOWN_HOST"
    } else {
        # Volatility works, extract the hostname safely!
        Write-Host "[+] Extracting Hostname/ComputerName from memory..." -ForegroundColor Green
        $envaroutput = & "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.envars | ConvertFrom-Csv
        $computername = $envaroutput | Where-Object { $_.Variable -eq "COMPUTERNAME" } | Select-Object -first 1 Value
        $hostname = $computername.Value 
    }
}
Write-Host "Computername: $hostname"

# Create directories safely using the correct ${hostname} variable
if (-not (Test-Path "${output_folder}\Working\${hostname}")) { mkdir "${output_folder}\Working\${hostname}" | Out-Null }
if (-not (Test-Path "${output_folder}\Results\${hostname}")) { mkdir "${output_folder}\Results\${hostname}" | Out-Null }

# Start Transcript
$start = Get-Date
$start_string = $start.tostring("yyyy-MM-dd_HHmmss")
Start-Transcript -Path "${output_folder}\Working\${hostname}\VolTriage_Process-processing-log-${start_string}.txt"

Write-Host "___  ___  ______  _____   " -ForegroundColor Cyan
Write-Host "   | |  \/_____ \/  _  \  " -ForegroundColor Red
Write-Host "   | |   |   ___/  /_\  \ " -ForegroundColor Cyan
Write-Host "   | |   |  |  /    |    \" -ForegroundColor Red
Write-Host "   |_|   |__|  \____|____/" -ForegroundColor Cyan

Write-Host "=============================================="
Write-Host "= Triage Processing Automation  =" -ForegroundColor Cyan
Write-Host "=============== TPA =========================" -ForegroundColor Cyan
Write-Host "=============================================="
Write-Host " "

$OutputEncoding = [console]::InputEncoding = [console]::OutputEncoding = New-Object System.Text.UTF8Encoding

Write-Host ("Processing started at..{0}" -f $start.tostring("yyyy-MM-dd_HH:mm:ss"))
Write-Host "============================="
Write-Host "=      Processing Memory Dump:  ="
Write-Host (${input_path})
Write-Host "============================="
Write-Host " "

# ====================================================================
# 4. EXECUTION PIPELINE ROUTING
# ====================================================================
if ($volatility_failed) {
    Write-Host "[!] Volatility failed to parse the memory image." -ForegroundColor Red
    
    if ([bool]$layerError) { Write-Host "    Reason: DTB Translation Layer Error (Likely Windows 11 24H2/25H2)" -ForegroundColor Yellow }
    elseif ([bool]$symbolError) { Write-Host "    Reason: Missing Symbol Table" -ForegroundColor Yellow }
    else { Write-Host "    Reason: Unknown Volatility Error" -ForegroundColor Yellow }

    $infoOutput | Out-File -Encoding utf8 -FilePath "${output_folder}\Working\Volatility-Failure-Log-$start_string.txt"
    
    Write-Host "[*] Initiating MemProcFS Fallback..." -ForegroundColor Cyan

    if ($input_path -match "\.e01$") {
        Write-Host "[X] FATAL: Cannot pass .E01 files to MemProcFS. Extract to .RAW or mount via Arsenal Image Mounter." -ForegroundColor Red
    } else {
        Write-Host "[+] Launching MemProcFS in a new window..." -ForegroundColor Green
        
        # Launching without -NoNewWindow so the user can see the progress clearly
        Start-Process -FilePath $memprocfs_exe -ArgumentList "-device `"$input_path`" -mount $mount_drive -forensic 1"
        
        Write-Host ""
        Write-Host "[!] ACTION REQUIRED: MemProcFS is currently analyzing the memory in the new console window." -ForegroundColor Yellow
        Write-Host "    Please monitor that window. Wait until it completes its initialization and forensic processing." -ForegroundColor Yellow
        Write-Host ""
        Read-Host "--> Press [ENTER] here once MemProcFS has finished to begin minidump extraction and Loki scanning"

        # Automated extraction of MemProcFS Process Minidumps
        $dump_dest = "${output_folder}\Extracted\${hostname}\MemProcFS_Dumps"
        if (-not (Test-Path $dump_dest)) { 
            New-Item -Path $dump_dest -ItemType Directory -Force | Out-Null 
        }

        Write-Host "[*] Extracting process minidumps from MemProcFS (\name directory)..." -ForegroundColor Cyan
        if (Test-Path "${mount_drive}:\name") {
            $nameFolders = Get-ChildItem -Path "${mount_drive}:\name" -Directory
            foreach ($folder in $nameFolders) {
                $folderName = $folder.Name
                $minidumpPath = Join-Path $folder.FullName "minidump\minidump.dmp"
                
                if (Test-Path $minidumpPath) {
                    $destFile = Join-Path $dump_dest "${folderName}_minidump.dmp"
                    Write-Host "    Copying dump for $folderName..."
                    Copy-Item -Path $minidumpPath -Destination $destFile -ErrorAction SilentlyContinue
                }
            }
            Write-Host "[+] Process dumps extracted to $dump_dest" -ForegroundColor Green

            # Hash extracted MemProcFS dumps
            Write-Host "Hashing extracted MemProcFS process dumps..."
            Get-ChildItem -Path $dump_dest -File -Recurse | Get-FileHash -Algorithm SHA256 | Select-Object Algorithm, Hash, Path | Export-Csv -Path "${output_folder}\Extracted\Extracted-MemProcFS_File_hash.${hostname}.csv" -NoTypeInformation

            # Run Loki on MemProcFS Dumps
            $loki_log = "${output_folder}\Extracted\loki_memprocfs_scan_${hostname}.log"
            Write-Host "Loki Signature Update...." -ForegroundColor Cyan
            if (Test-Path $loki_upd) {
                Start-Process -FilePath $loki_upd -Wait -NoNewWindow
            }
            if (Test-Path $loki_exe) {
                Write-Host "Scanning directory: $dump_dest"
                Start-Process -FilePath $loki_exe -ArgumentList "--noprocscan -p `"$dump_dest`" -l `"$loki_log`"" -Wait -NoNewWindow
                Write-Host "[+] Loki scan complete. Log saved to: $loki_log" -ForegroundColor Green
            } else {
                Write-Host "[!] Loki executable not found at ${loki_exe}. Skipping scan." -ForegroundColor Yellow
            }
        } else {
            Write-Host "[!] Could not access drive ${mount_drive}:\name. Check MemProcFS mount status." -ForegroundColor Red
        }
    }
} 
else {
    # ====================================================================
    # VOLATILITY PIPELINE: Executes if windows.info passes
    # ====================================================================
    
	Write-Host "[+] Volatility compatibility check passed. Proceeding with Volatility pipeline." -ForegroundColor Green
	
    $dump_dir = "$output_folder\Extracted\${hostname}"

    Write-Host "Creation of folders for dumping memory artefacts"
    if (-not (Test-Path "${dump_dir}\procdump")) { mkdir "${dump_dir}\procdump" | Out-Null }
    if (-not (Test-Path "${dump_dir}\dlldump")) { mkdir "${dump_dir}\dlldump" | Out-Null }
    if (-not (Test-Path "${dump_dir}\moddump")) { mkdir "${dump_dir}\moddump" | Out-Null }
    if (-not (Test-Path "${dump_dir}\malfind")) { mkdir "${dump_dir}\malfind" | Out-Null }
    if (-not (Test-Path "${dump_dir}\memdump")) { mkdir "${dump_dir}\memdump" | Out-Null }

   Write-Host "Listing processes with Volatility"
    & "${tools_folder}\vol.exe" -r pretty -o "${dump_dir}\procdump" --single-location "file://${vol_input_path}" windows.pslist.PsList --dump | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.pslist.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.pslist.PsList | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.pslist.csv"
	
    Write-Host "Scanning for processes with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.psscan.PsScan | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.psscan.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.psscan.PsScan | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.psscan.csv"
    
    Write-Host "Processing pstree.PsTree with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.pstree.PsTree | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.pstree.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.pstree.PsTree | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.pstree.csv"
    
    Write-Host "Processing netscan with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.netscan.NetScan | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.netscan.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.netscan.NetScan | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.netscan.csv"
    
    Write-Host "Processing netstat with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.netstat.NetStat | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.netstat.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.netstat.NetStat | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.netstat.csv"
    
    Write-Host "Processing CmdLine with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.cmdline.CmdLine | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.CmdLine.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.cmdline.CmdLine | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.CmdLine.csv"
    
    Write-Host "Processing DLLlist with Volatility"
    & "${tools_folder}\vol.exe" -r pretty -o "${dump_dir}\dlldump" --single-location "file://${vol_input_path}" windows.dlllist.DllList --dump | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.DLLList.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.dlllist.DllList | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.DLLList.csv"
    
    Write-Host "Scanning for mutexes with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.mutantscan.MutantScan | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.mutantscan.txt"
    & "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.mutantscan.MutantScan | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.mutantscan.csv"
	
    Write-Host "Processing list of loaded modules with Volatility"
    & "${tools_folder}\vol.exe" -r pretty -o "${dump_dir}\moddump" --single-location "file://${vol_input_path}" windows.modules.Modules --dump | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.modules.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.modules.Modules | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.modules.csv"
    
    Write-Host "Searching hidden and injected code with Volatility malfind"
    & "${tools_folder}\vol.exe" -r pretty -o "${dump_dir}\malfind"  --single-location "file://${vol_input_path}" windows.malware.malfind.Malfind --dump | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.malfind.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.malware.malfind.Malfind | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.malfind.csv"
    
    Write-Host "Processing ssdt.SSDT with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.ssdt.SSDT | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.ssdt.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.ssdt.SSDT | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.ssdt.csv"
    
    Write-Host "Processing driverirp.DriverIrp with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.driverirp.DriverIrp | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.driverirp.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.driverirp.DriverIrp | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.driverirp.csv"
    
    Write-Host "Processing info.Info with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.info.Info | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.info.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.info.Info | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.info.csv"
    
    Write-Host "Getting SIDs for each process with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.getsids.GetSIDs | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.getsids.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.getsids.GetSIDs | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.getsids.csv"
    
    Write-Host "Listing process token sids with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.getservicesids.GetServiceSIDs | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.getservicesids.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.getservicesids.GetServiceSIDs | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.getservicesids.csv"
    
    Write-Host "Processing Driverscan with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.driverscan.DriverScan | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.driverscan.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.driverscan.DriverScan | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.driverscan.csv"
    
    Write-Host "Processing Handles with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.handles.Handles | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.handles.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.handles.Handles | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.handles.csv"
    
    <# Comment 
    Write-Host "Scanning for file objects present in memory with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.filescan.FileScan | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.filescan.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.filescan.FileScan | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.filescan.csv"
    Write-Host "dumping lsa secrets with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.cachedump.Cachedump | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.cachedump.txt"
    Write-Host "dumping credential hashes with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.lsadump.Lsadump | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.lsadump.txt" 
    Comment#>
    
    Write-Host "Listing tree based on drivers and attached devices"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.devicetree.DeviceTree | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.devicetree.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.devicetree.DeviceTree | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.devicetree.csv"
    
    Write-Host "Determines if any loaded drivers were hidden by a rootkit via windows.drivermodule.DriverModule"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.malware.drivermodule.DriverModule | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.drivermodule.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.malware.drivermodule.DriverModule | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.drivermodule.csv"
    
    Write-Host "Extract Import Address Table to list API (functions) used by a program contained in external libraries via windows.iat.IAT"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.iat.IAT | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.iat.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.iat.IAT | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.iat.csv"
    
    Write-Host "Lists the loaded modules via windows.ldrmodules.LdrModules"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.malware.ldrmodules.LdrModules | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.ldrmodules.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.malware.ldrmodules.LdrModules | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.ldrmodules.csv"
    
    Write-Host "Looks for signs of Skeleton Key malware"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.malware.skeleton_key_check.Skeleton_Key_Check | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.skeletonkeycheck.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.malware.skeleton_key_check.Skeleton_Key_Check | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.skeletonkeycheck.csv"
    
    Write-Host "Dumping full process memmaps"
    & "${tools_folder}\vol.exe" -r pretty -o "${dump_dir}\memdump" --single-location "file://${vol_input_path}" windows.memmap.Memmap --dump | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.memmap.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.memmap.Memmap | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.memmap.csv"
    
    Write-Host "Extracting details of Virtual Address Descriptor (VAD) nodes"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.vadinfo.VadInfo | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.vadinfo.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.vadinfo.VadInfo | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.vadinfo.csv"
	
    Write-Host "Detect rootkits by identifying hidden processes using windows.psxview"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.malware.psxview.PsXView | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.psxview.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.malware.psxview.PsXView | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.psxview.csv"
	
    Write-Host "Check for hollowed processes using windows.hollowprocesses"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.malware.hollowprocesses.HollowProcesses | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.hollowprocess.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.malware.hollowprocesses.HollowProcesses | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.hollowprocess.csv"
	
    Write-Host "Extracting UserAssist registry keys"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.registry.userassist.UserAssist | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.userassist.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.registry.userassist.UserAssist | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.userassist.csv"
	
    Write-Host "Extracting Application Compatibility Cache (ShimCache) Data"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.shimcachemem.ShimcacheMem | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.shimcache.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.shimcachemem.ShimcacheMem | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.shimcache.csv"
	
    Write-Host "Extracting AmCache Data"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.registry.amcache.Amcache | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.amcache.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.registry.amcache.Amcache | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.amcache.csv"
	
    Write-Host "List process threads using Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.threads.Threads | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.threads.txt"
	& "${tools_folder}\vol.exe" -r csv --single-location "file://${vol_input_path}" windows.threads.Threads | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.threads.csv"
	
    Write-Host "Creating Timeline with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" timeliner.Timeliner | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.Memory.Timeline.txt"
	
	# ====================================================================
    # Hashing Exported Files
    # ====================================================================
	Write-Host "Hashing all the files which were dumped" -ForegroundColor Red
	Get-ChildItem -Path ${dump_dir} -File -Recurse | Get-FileHash -Algorithm SHA256 | Select-Object Algorithm, Hash, Path | Export-Csv -Path "${output_folder}\Extracted\Extracted-File_hash.${hostname}.csv" -NoTypeInformation

	# ====================================================================
	# Loki IOC Scan
	# ====================================================================
	Write-Host "Starting Loki IOC scan on extracted files..." -ForegroundColor Cyan
	
	$loki_log = "${output_folder}\Extracted\loki_scan_${hostname}.log"
	
    Write-Host "Loki Signature Update...." -ForegroundColor Cyan
	if (Test-Path $loki_upd) {
			Start-Process -FilePath $loki_upd -WorkingDirectory $loki_dir -Wait -NoNewWindow
	}
    
	if (Test-Path $loki_exe) {
			Write-Host "Scanning directory: ${dump_dir}"
			Start-Process -FilePath $loki_exe -WorkingDirectory $loki_dir -ArgumentList "--noprocscan -p `"${dump_dir}`" -l `"${loki_log}`"" -Wait -NoNewWindow
			Write-Host "Loki scan complete. Log saved to: ${loki_log}" -ForegroundColor Green
	} else {
			Write-Host "[!] Loki executable not found at ${loki_exe}. Skipping IOC scan." -ForegroundColor Yellow
	}
}

$end = Get-Date
$time = ($end - $start).TotalSeconds
Write-Host ("Processing completed at {0} in {1:n1} Seconds" -f $end.tostring("yyyy-MM-dd_HHmmss"), $time) -ForegroundColor Red
Write-Host "Have a PRIME Day!" -ForegroundColor Cyan
Stop-Transcript
