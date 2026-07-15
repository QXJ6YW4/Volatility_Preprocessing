<#
.SYNOPSIS
	Automatic memory processing script
.DESCRIPTION
	This script is a submodule for Triage_Process to automate memory (RAM) processing using Volatility3 (windows compiled version)
.NOTES
	Name:		VolAutomation (Volatility Automation)
	Version:	0.1
	Date:		2026-07-14
	Author:		Arzan Elchidana
.EXAMPLE
	just submit the full path to the memory dump to VolTriage_Process.ps1 
	Supply values for the following parameters:
    input_path: I:\Raw-Memory\memdump.mem
    hostname: SYSTEMNAME
    output_folder: \\path\opCASENAME_WP
	#>

param(
    [Parameter(Mandatory=$true)][string] $input_path,
    [Parameter(Mandatory=$true)][string] $output_folder,
	[Parameter(Mandatory=$true)][string] $hostname
)

$tools_folder = "$PSScriptRoot\Volatility3"

 if (-not (Test-Path "${output_folder}\Working\Mem_Analysis")) {
mkdir ${output_folder}\Working\Mem_Analysis
}

Start-Transcript -Path "${output_folder}\Working\Mem_Analysis\VolTriage_Process-processing-log-$((get-date).tostring("yyyy-MM-dd_HHmmss")).txt"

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

#if (-not (Test-Path "$env:TEMP\Vol3symbols")) {
#	Copy-Item -Path $PSScriptRoot\Volatility3\symbols -Destination $env:TEMP\Vol3symbols -Recurse
#	}


$OutputEncoding = [console]::InputEncoding = [console]::OutputEncoding = New-Object System.Text.UTF8Encoding
#New-Item -Path Env:\PYTHONIOENCODING -Value 'utf-8'
#& "$env:windir\system32\chcp.com" 65001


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
if (${input_path} -match '^[a-zA-Z]:') {
    # Fix for local drives (e.g., D:\) to ensure 3 slashes in the file:/// URI
    ${input_path} = "/" + ${input_path}.Replace('\', '/')
} elseif (${input_path} -match '^\\\\') {
    # Fix for network drives to ensure 2 slashes in the file:// URI
    ${input_path} = ${input_path}.Substring(2).Replace('\', '/')
}

#determine computername

Write-Host "running volatility envars plugin to determine computer name"
$envaroutput = & "${tools_folder}\vol.exe" -v -r pretty --single-location "file://${input_path}" windows.envars 2>&1 

# error handling
$volerror = $envaroutput | Select-String -Pattern "pdbconv.py"
if ([bool]$volerror) {
	Write-Host "volatility failed - missing symbol table: $volerror"
	$volerror | Out-File -Encoding utf8 -FilePath "${output_folder}\Working\Volatility-failed-missing-symbols-$start_string.txt"
	${input_path} | Out-File -Append -Encoding utf8 -FilePath "${output_folder}\Working\Volatility-failed-missing-symbols-$start_string.txt"
}

else {
	if (-not ([bool]$hostname)) {
	$envaroutput = & "${tools_folder}\vol.exe" -r pretty --single-location "file://${input_path}" windows.envars | ConvertFrom-Csv
	$computername = $envaroutput | Where-Object { $_.Variable -eq "COMPUTERNAME" } | Select-Object -first 1 Value
	$hostname = $computername.Value }
Write-Host "Computername: $hostname"
}
	
if (-not (Test-Path "${output_folder}\Results\${hostname}")) {
mkdir ${output_folder}\Results\${hostname}
}


# Define the new working directory inside your provided $wp_dir
$dump_dir = "$output_folder\Extracted\${hostname}"

Write-Host "Creation of folders for dumping memory artefacts"
if (-not (Test-Path "${dump_dir}\procdump")) {
    mkdir "${dump_dir}\procdump"
}
Write-Host ""
if (-not (Test-Path "${dump_dir}\dlldump")) {
    mkdir "${dump_dir}\dlldump"
}
Write-Host ""
if (-not (Test-Path "${dump_dir}\moddump")) {
    mkdir "${dump_dir}\moddump"
}
if (-not (Test-Path "${dump_dir}\malfind")) {
    mkdir "${dump_dir}\malfind"
}
if (-not (Test-Path "${dump_dir}\memdump")) {
    mkdir "${dump_dir}\memdump"
}
# saving previously received envars results
$envaroutput | Export-Csv -Path ${output_folder}\Results\${hostname}\${hostname}.envars.csv -NoTypeInformation
Write-Host "Listing processes with Volatility"
& "${tools_folder}\vol.exe" -r pretty -o "${dump_dir}\procdump" --single-location "file://${input_path}" windows.pslist.PsList --dump | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.pslist.txt"
Write-Host "Scanning for processes with Volatility"
& "${tools_folder}\vol.exe" -r pretty --single-location "file://${input_path}" windows.psscan.PsScan | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.psscan.txt"
Write-Host "Processing pstree.PsTree with Volatility"
& "${tools_folder}\vol.exe" --single-location "file://${input_path}" windows.pstree.PsTree | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.pstree.txt"
Write-Host "Processing netscan with Volatility"
& "${tools_folder}\vol.exe" -r pretty --single-location "file://${input_path}" windows.netscan.NetScan | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.netscan.txt"
Write-Host "Processing netstat with Volatility"
& "${tools_folder}\vol.exe" -r pretty --single-location "file://${input_path}" windows.netstat.NetStat | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.netstat.txt"
Write-Host "Processing CmdLine with Volatility"
& "${tools_folder}\vol.exe" -r pretty --single-location "file://${input_path}" windows.cmdline.CmdLine | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.CmdLine.txt"
Write-Host "Processing DLLlist with Volatility"
& "${tools_folder}\vol.exe" -r pretty -o "${dump_dir}\dlldump" --single-location "file://${input_path}" windows.dlllist.DllList --dump | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.DLLList.txt"
Write-Host "Scanning for mutexes with Volatility"
& "${tools_folder}\vol.exe" -r pretty --single-location "file://${input_path}" windows.mutantscan.MutantScan | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.mutantscan.txt"
Write-Host "Processing list of loaded modules with Volatility"
& "${tools_folder}\vol.exe" -r pretty -o "${dump_dir}\moddump" --single-location "file://${input_path}" windows.modules.Modules --dump | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.modules.txt"
Write-Host "searching hidden and injected code with Volatility malfind"
& "${tools_folder}\vol.exe" -r pretty -o "${dump_dir}\malfind"  --single-location "file://${input_path}" windows.malware.malfind.Malfind --dump | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.malfind.txt"
Write-Host "Processing ssdt.SSDT with Volatility"
& "${tools_folder}\vol.exe" -r pretty --single-location "file://${input_path}" windows.ssdt.SSDT | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.ssdt.txt"
Write-Host "Processing driverirp.DriverIrp with Volatility"
& "${tools_folder}\vol.exe" -r pretty --single-location "file://${input_path}" windows.driverirp.DriverIrp | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.driverirp.txt"
Write-Host "Processing info.Info with Volatility"
& "${tools_folder}\vol.exe" -r pretty --single-location "file://${input_path}" windows.info.Info | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.info.txt"
Write-Host "Getting SIDs for each process with Volatility"
& "${tools_folder}\vol.exe" -r pretty --single-location "file://${input_path}" windows.getsids.GetSIDs | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.getsids.txt"
Write-Host "Listing process token sids with Volatility"
& "${tools_folder}\vol.exe" -r pretty --single-location "file://${input_path}" windows.getservicesids.GetServiceSIDs | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.getservicesids.txt"
Write-Host "Processing Driverscan with Volatility"
& "${tools_folder}\vol.exe" -r pretty --single-location "file://${input_path}" windows.driverscan.DriverScan | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.driverscan.txt"
Write-Host "Processing Handles with Volatility"
& "${tools_folder}\vol.exe" -r pretty --single-location "file://${input_path}" windows.handles.Handles | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.handles.txt"
Write-Host "Scanning for file objects present in memory with Volatility"
& "${tools_folder}\vol.exe" -r pretty --single-location "file://${input_path}" windows.filescan.FileScan | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.filescan.txt"
Write-Host "dumping lsa secrets with Volatility"
& "${tools_folder}\vol.exe" -r pretty --single-location "file://${input_path}" windows.cachedump.Cachedump | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.cachedump.txt"
Write-Host "dumping credential hashes with Volatility"
& "${tools_folder}\vol.exe" -r pretty --single-location "file://${input_path}" windows.lsadump.Lsadump | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.lsadump.txt"
Write-Host "Listing tree based on drivers and attached devices"
& "${tools_folder}\vol.exe" -r pretty --single-location "file://${input_path}" windows.devicetree.DeviceTree | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.devicetree.txt"
Write-Host "Determines if any loaded drivers were hidden by a rootkit via windows.drivermodule.DriverModule"
& "${tools_folder}\vol.exe" -r pretty --single-location "file://${input_path}" windows.malware.drivermodule.DriverModule | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.drivermodule.txt"
Write-Host "Extract Import Address Table to list API (functions) used by a program contained in external libraries via windows.iat.IAT"
& "${tools_folder}\vol.exe" -r pretty --single-location "file://${input_path}" windows.iat.IAT | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.iat.txt"
Write-Host "Lists the loaded modules via windows.ldrmodules.LdrModules"
& "${tools_folder}\vol.exe" -r pretty --single-location "file://${input_path}" windows.ldrmodules.LdrModules | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.ldrmodules.txt"
Write-Host "Looks for signs of Skeleton Key malware"
& "${tools_folder}\vol.exe" -r pretty --single-location "file://${input_path}" windows.malware.skeleton_key_check.Skeleton_Key_Check | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.skeletonkeycheck.txt"
Write-Host "Dumping full process memmaps"
& "${tools_folder}\vol.exe" -r pretty -o "${dump_dir}\memdump" --single-location "file://${input_path}" windows.memmap.Memmap --dump | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.memmap.txt"


Write-Host "Creating Timeline with Volatility"
& "${tools_folder}\vol.exe" -r pretty --single-location "file://${input_path}" timeliner.Timeliner | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.Memory.Timeline.txt"


<# #Write-Host "Extracting all processes using procdump"
#& "${tools_folder}\vol.exe" -r pretty -o "${dump_dir}\procdump" --single-location "file://${input_path}" windows.procdump | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.procdump.txt"
Write-Host "Scanning exported processes for evidence of Cobal Strike beacons"
& "$PSScriptRoot\1768.exe" "${dump_dir}\memdump\*"  | Out-File -Encoding utf8 -FilePath "${output_folder}\Results\${hostname}\${hostname}.Memory.1768.txt"
# check if cobalt strike was found 
$filePath = "${output_folder}\Results\${hostname}\${hostname}.Memory.1768.txt"
$pattern = "Cobalt Strike"
$matches = Select-String -Path $filePath -Pattern $pattern
if ($matches.Length -gt 0) {
    Write-Host -Object "Cobalt Strike configuration was found!!!" -ForegroundColor Red -BackgroundColor Black -NoNewline
	Write-Host -Object "Cobalt Strike configuration was found!!!" -ForegroundColor Red -BackgroundColor Black -NoNewline
	Write-Host -Object "Cobalt Strike configuration was found!!! check $filePath" -ForegroundColor Red -BackgroundColor Black -NoNewline
	}
#>

<# if (-not (Test-Path "${output_folder}\Extracted\${hostname}")) {
	mkdir "${output_folder}\Extracted\${hostname}"
}
Move-Item -Path "${dump_dir}\malfind" -Destination "${output_folder}\Extracted\${hostname}"
Move-Item -Path "${dump_dir}\moddump" -Destination "${output_folder}\Extracted\${hostname}"
Move-Item -Path "${dump_dir}\dlldump" -Destination "${output_folder}\Extracted\${hostname}"
Move-Item -Path "${dump_dir}\procdump" -Destination "${output_folder}\Extracted\${hostname}"
Move-Item -Path "${dump_dir}\memdump" -Destination "${output_folder}\Extracted\${hostname}"
} #>

$end = Get-Date
$time = ($end - $start).TotalSeconds
Write-Host ("Processing completed at {0} in {1:n1} Seconds" -f $end.tostring("yyyy-MM-dd_HHmmss"), $time)
Write-Host "Have a nice Day!"
Stop-Transcript
