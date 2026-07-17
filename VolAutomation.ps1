<#
.SYNOPSIS
	Automatic memory processing script with MemProcFS fallback
.DESCRIPTION
	This script automates memory processing using Volatility3. If Volatility fails 
    (e.g., due to Windows 11 24H2/25H2 DTB translation errors), it automatically 
    fails over to mounting the image via MemProcFS for manual extraction.
.NOTES
	Name:		VolAutomation (Volatility Automation)
	Version:	0.3
	Date:		2026-07-17
	Author:		Arzan Elchidana
#>

param(
    [Parameter(Mandatory=$true)][string] $input_path,
    [Parameter(Mandatory=$true)][string] $output_folder,
    [Parameter(Mandatory=$true)][string] $hostname
)

$tools_folder = "$PSScriptRoot\Volatility3"
$memprocfs_exe = "$PSScriptRoot\MemProcFS\MemProcFS.exe" 
$mount_drive = "M"

if (-not (Test-Path "${output_folder}\Working\$(hostname)")) {
    mkdir "${output_folder}\Working\$(hostname)" | Out-Null
}

Start-Transcript -Path "${output_folder}\Working\$(hostname)\VolTriage_Process-processing-log-$((get-date).tostring("yyyy-MM-dd_HHmmss")).txt"

Write-Host "___  ___  ______  _____   "
Write-Host "   | |  \/_____ \/  _  \  "
Write-Host "   | |   |   ___/  /_\  \ "
Write-Host "   | |   |  |  /    |    \"
Write-Host "   |_|   |__|  \____|____/"

Write-Host "=============================================="
Write-Host "= Triage Processing Automation  ="
Write-Host "=============== TPA ========================="
Write-Host "=============================================="
Write-Host " "

$OutputEncoding = [console]::InputEncoding = [console]::OutputEncoding = New-Object System.Text.UTF8Encoding

Write-Host "============================="
Write-Host " "
$start = Get-Date
$start_string = $start.tostring("yyyy-MM-dd_HHmmss")
$outfilename = "VolTriage_Process-${hostname}-console-log-${start_string}.txt"

Write-Host ("Processing started at..{0}" -f $start.tostring("yyyy-MM-dd_HH:mm:ss"))
Write-Host " " 
Write-Host "============================="
Write-Host "=      Processing Memory Dump:  ="
Write-Host (${input_path})
Write-Host "============================="
Write-Host " "

# Adapting path to memdump for vol patch
$vol_input_path = $input_path
if ($vol_input_path -match '^[a-zA-Z]:') {
    $vol_input_path = "/" + $vol_input_path.Replace('\', '/')
} elseif ($vol_input_path -match '^\\\\') {
    $vol_input_path = $vol_input_path.Substring(2).Replace('\', '/')
}

# ====================================================================
# PRE-CHECK: Test with windows.info to see if Volatility can parse it
# ====================================================================
Write-Host "[*] Testing memory image compatibility with Volatility (windows.info)..." -ForegroundColor Cyan
$infoOutput = & "${tools_folder}\vol.exe" -v --single-location "file://${vol_input_path}" windows.info 2>&1

$layerError = $infoOutput | Select-String -Pattern "Unsatisfied requirement plugins.Info.kernel.layer_name"
$symbolError = $infoOutput | Select-String -Pattern "pdbconv.py"

if ($LASTEXITCODE -ne 0 -or [bool]$layerError -or [bool]$symbolError) {
    Write-Host "[!] Volatility failed to parse the memory image." -ForegroundColor Red
    
    if ([bool]$layerError) { Write-Host "    Reason: DTB Translation Layer Error (Likely Windows 11 24H2/25H2)" -ForegroundColor Yellow }
    elseif ([bool]$symbolError) { Write-Host "    Reason: Missing Symbol Table" -ForegroundColor Yellow }
    else { Write-Host "    Reason: Unknown Volatility Error" -ForegroundColor Yellow }

    $infoOutput | Out-File -Encoding utf8 -FilePath "${output_folder}\Working\Volatility-Failure-Log-$start_string.txt"
    
    Write-Host "[*] Initiating MemProcFS Fallback..." -ForegroundColor Cyan

    if ($input_path -match "\.e01$") {
        Write-Host "[X] FATAL: Cannot pass .E01 files to MemProcFS. Extract to .RAW or mount via Arsenal Image Mounter." -ForegroundColor Red
    } else {
        Write-Host "[+] Launching MemProcFS on drive ${mount_drive}:\" -ForegroundColor Green
        Start-Process -FilePath $memprocfs_exe -ArgumentList "-device `"$input_path`" -forensic 1" -NoNewWindow
        
        Write-Host "[*] Allowing 10 seconds for VMM engine to initialize virtual file system..."
        Start-Sleep -Seconds 10
        Write-Host "[+] Fallback complete. You may now analyse
		" -ForegroundColor Green
    }
} 
else {
    # ====================================================================
    # VOLATILITY PIPELINE: Executes if windows.info passes
    # ====================================================================
    Write-Host "[+] Volatility compatibility check passed. Proceeding with Volatility pipeline." -ForegroundColor Green
    
    if (-not ([bool]$hostname)) {
        Write-Host "Running envars plugin to determine computer name..."
        $envaroutput = & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.envars | ConvertFrom-Csv
        $computername = $envaroutput | Where-Object { $_.Variable -eq "COMPUTERNAME" } | Select-Object -first 1 Value
        $hostname = $computername.Value 
    }
    Write-Host "Computername: $hostname"

    if (-not (Test-Path "${output_folder}\Results\${hostname}")) {
        mkdir "${output_folder}\Results\${hostname}" | Out-Null
    }

    $dump_dir = "$output_folder\Extracted\${hostname}"

    Write-Host "Creation of folders for dumping memory artefacts"
    if (-not (Test-Path "${dump_dir}\procdump")) { mkdir "${dump_dir}\procdump" | Out-Null }
    if (-not (Test-Path "${dump_dir}\dlldump")) { mkdir "${dump_dir}\dlldump" | Out-Null }
    if (-not (Test-Path "${dump_dir}\moddump")) { mkdir "${dump_dir}\moddump" | Out-Null }
    if (-not (Test-Path "${dump_dir}\malfind")) { mkdir "${dump_dir}\malfind" | Out-Null }
    if (-not (Test-Path "${dump_dir}\memdump")) { mkdir "${dump_dir}\memdump" | Out-Null }

    Write-Host "Listing processes with Volatility"
    & "${tools_folder}\vol.exe" -r pretty -o "${dump_dir}\procdump" --single-location "file://${vol_input_path}" windows.pslist.PsList --dump | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.pslist.txt"
    Write-Host "Scanning for processes with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.psscan.PsScan | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.psscan.txt"
    Write-Host "Processing pstree.PsTree with Volatility"
    & "${tools_folder}\vol.exe" --single-location "file://${vol_input_path}" windows.pstree.PsTree | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.pstree.txt"
    Write-Host "Processing netscan with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.netscan.NetScan | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.netscan.txt"
    Write-Host "Processing netstat with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.netstat.NetStat | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.netstat.txt"
    Write-Host "Processing CmdLine with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.cmdline.CmdLine | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.CmdLine.txt"
    Write-Host "Processing DLLlist with Volatility"
    & "${tools_folder}\vol.exe" -r pretty -o "${dump_dir}\dlldump" --single-location "file://${vol_input_path}" windows.dlllist.DllList --dump | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.DLLList.txt"
    Write-Host "Scanning for mutexes with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.mutantscan.MutantScan | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.mutantscan.txt"
    Write-Host "Processing list of loaded modules with Volatility"
    & "${tools_folder}\vol.exe" -r pretty -o "${dump_dir}\moddump" --single-location "file://${vol_input_path}" windows.modules.Modules --dump | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.modules.txt"
    Write-Host "searching hidden and injected code with Volatility malfind"
    & "${tools_folder}\vol.exe" -r pretty -o "${dump_dir}\malfind"  --single-location "file://${vol_input_path}" windows.malware.malfind.Malfind --dump | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.malfind.txt"
    Write-Host "Processing ssdt.SSDT with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.ssdt.SSDT | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.ssdt.txt"
    Write-Host "Processing driverirp.DriverIrp with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.driverirp.DriverIrp | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.driverirp.txt"
    Write-Host "Processing info.Info with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.info.Info | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.info.txt"
    Write-Host "Getting SIDs for each process with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.getsids.GetSIDs | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.getsids.txt"
    Write-Host "Listing process token sids with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.getservicesids.GetServiceSIDs | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.getservicesids.txt"
    Write-Host "Processing Driverscan with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.driverscan.DriverScan | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.driverscan.txt"
    Write-Host "Processing Handles with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.handles.Handles | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.handles.txt"
    <#Write-Host "Scanning for file objects present in memory with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.filescan.FileScan | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.filescan.txt"
    Write-Host "dumping lsa secrets with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.cachedump.Cachedump | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.cachedump.txt"
    Write-Host "dumping credential hashes with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.lsadump.Lsadump | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.lsadump.txt" #>
    Write-Host "Listing tree based on drivers and attached devices"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.devicetree.DeviceTree | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.devicetree.txt"
    Write-Host "Determines if any loaded drivers were hidden by a rootkit via windows.drivermodule.DriverModule"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.malware.drivermodule.DriverModule | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.drivermodule.txt"
    Write-Host "Extract Import Address Table to list API (functions) used by a program contained in external libraries via windows.iat.IAT"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.iat.IAT | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.iat.txt"
    Write-Host "Lists the loaded modules via windows.ldrmodules.LdrModules"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.malware.ldrmodules.LdrModules | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.ldrmodules.txt"
    Write-Host "Looks for signs of Skeleton Key malware"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.malware.skeleton_key_check.Skeleton_Key_Check | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.skeletonkeycheck.txt"
    Write-Host "Dumping full process memmaps"
    & "${tools_folder}\vol.exe" -r pretty -o "${dump_dir}\memdump" --single-location "file://${vol_input_path}" windows.memmap.Memmap --dump | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.memmap.txt"
    Write-Host "Extracting details of Virtual Address Descriptor (VAD) nodes"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.vadinfo.VadInfo | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.vadinfo.txt"
	Write-Host "Detect rootkits by identifying hidden processes using windows.psxview"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.malware.psxview.PsXView | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.psxview.txt"
	Write-Host "Check for hollowed processes using windows.hollowprocesses"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.malware.hollowprocesses.HollowProcesses | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.hollowprocess.txt"
	Write-Host "Extracting UserAssist registry keys"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.registry.userassist.UserAssist | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.userassist.txt"
	Write-Host "Extracting Application Compatibility Cache (ShimCache) Data"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.shimcachemem.ShimcacheMem | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.shimcache.txt"

	Write-Host "Extracting AmCache Data"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" windows.registry.amcache.Amcache | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.amcache.txt"
	
	Write-Host "Creating Timeline with Volatility"
    & "${tools_folder}\vol.exe" -r pretty --single-location "file://${vol_input_path}" timeliner.Timeliner | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.Memory.Timeline.txt"

}

$end = Get-Date
$time = ($end - $start).TotalSeconds
Write-Host ("Processing completed at {0} in {1:n1} Seconds" -f $end.tostring("yyyy-MM-dd_HHmmss"), $time)
Write-Host "Have a nice Day!"
Stop-Transcript
