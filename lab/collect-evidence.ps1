<#
.SYNOPSIS
  Export the raw WIN-LAB evidence for a case from Splunk into CSV files.

.DESCRIPTION
  Collects only. It does not judge, rank or explain anything, and it does not read DetectForge's
  triggered alerts: the analysis belongs to the analyst.

  To keep Case 2 blind, PowerShell script-block events (EID 4104) that contain the simulation
  script's own source are left out. The number left out is recorded in manifest.json.

  You are asked for your Splunk login. It is used for this run only and is never saved.
  All times in the output are UTC.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File lab\collect-evidence.ps1
  powershell -ExecutionPolicy Bypass -File lab\collect-evidence.ps1 -Minutes 60
  powershell -ExecutionPolicy Bypass -File lab\collect-evidence.ps1 -Start "2026-12-20 17:05" -End "2026-12-20 17:15"   # your local time
#>
param(
  [ValidatePattern('^[a-z0-9-]+$')][string]$Case = 'case-02',
  [ValidateRange(1, 1440)][int]$Minutes = 30,
  [datetime]$Start,
  [datetime]$End,
  [ValidatePattern('^https?://(127\.0\.0\.1|localhost)(:\d+)?$')][string]$BaseUrl = 'https://127.0.0.1:8089',
  [pscredential]$Credential
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$repo = Split-Path $PSScriptRoot -Parent

if (-not $PSBoundParameters.ContainsKey('End')) { $End = Get-Date }
if (-not $PSBoundParameters.ContainsKey('Start')) { $Start = $End.AddMinutes(-$Minutes) }
if ($Start -ge $End) { throw 'Start must be earlier than End.' }
$from = ([DateTimeOffset]$Start).ToUnixTimeSeconds()
$to   = ([DateTimeOffset]$End).ToUnixTimeSeconds()

if (-not $Credential) { $Credential = Get-Credential -Message 'Splunk login (the one you use in Splunk Web)' }
if (-not $Credential) { throw 'No Splunk login given.' }
$pair = '{0}:{1}' -f $Credential.UserName, $Credential.GetNetworkCredential().Password
$headers = @{ Authorization = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($pair)) }
$pair = $null

# The lab's Splunk uses a self-signed certificate. Accept it for this PC only, never for another host.
if (-not ('LabLoopbackCertPolicy' -as [type])) {
  Add-Type @'
using System.Net; using System.Security.Cryptography.X509Certificates;
public class LabLoopbackCertPolicy : ICertificatePolicy {
  public bool CheckValidationResult(ServicePoint sp, X509Certificate cert, WebRequest req, int problem) {
    return problem == 0 || req.RequestUri.IsLoopback;
  }
}
'@
}
[Net.ServicePointManager]::CertificatePolicy = New-Object LabLoopbackCertPolicy
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$utc = 'eval time_utc=strftime(_time,"%Y-%m-%d %H:%M:%S")'
$own = 'EventCode=4104 "simulations.ps1"'
# Splunk extracts each Sysmon field twice (its own key=value pass plus the lab app's). Keep the last value, the real one.
function Select-Last([string]$Fields) { "foreach $Fields [ eval <<FIELD>>=mvindex('<<FIELD>>',-1) ]" }
$queries = [ordered]@{
  '01_event_counts'    = "(index=sysmon OR index=wineventlog) | stats count by index EventCode | sort index EventCode"
  '02_processes'       = "index=sysmon EventCode=1 | sort 0 _time | $utc | $(Select-Last 'User IntegrityLevel ParentImage ParentCommandLine Image CommandLine ProcessId ParentProcessId ProcessGuid ParentProcessGuid Hashes') | table time_utc User IntegrityLevel ParentImage ParentCommandLine Image CommandLine ProcessId ParentProcessId ProcessGuid ParentProcessGuid Hashes"
  '03_network'         = "index=sysmon (EventCode=3 OR EventCode=22) | sort 0 _time | $utc | $(Select-Last 'User Image DestinationIp DestinationPort QueryName QueryResults ProcessGuid') | table time_utc EventCode User Image DestinationIp DestinationPort QueryName QueryResults ProcessGuid"
  '04_files_registry'  = "index=sysmon (EventCode=11 OR EventCode=12 OR EventCode=13 OR EventCode=14 OR EventCode=15 OR EventCode=23 OR EventCode=26) | sort 0 _time | $utc | $(Select-Last 'User Image TargetFilename TargetObject Details ProcessGuid') | table time_utc EventCode User Image TargetFilename TargetObject Details ProcessGuid"
  '05_other_sysmon'    = "index=sysmon NOT (EventCode=1 OR EventCode=3 OR EventCode=11 OR EventCode=12 OR EventCode=13 OR EventCode=14 OR EventCode=15 OR EventCode=22 OR EventCode=23 OR EventCode=26) | sort 0 _time | $utc | table time_utc EventCode _raw"
  '06_windows_events'  = "index=wineventlog NOT ($own) | sort 0 _time | $utc | table time_utc source EventCode _raw"
  '07_left_out_count'  = "index=wineventlog $own | stats count"
}

$stamp = $End.ToUniversalTime().ToString('yyyyMMdd-HHmmss')
$out = Join-Path $repo "cases\evidence\$Case-$stamp"
if (Test-Path $out) { throw "Evidence folder already exists: $out" }
New-Item -ItemType Directory $out | Out-Null

$files = @()
$leftOut = $null
try {
  foreach ($name in $queries.Keys) {
    $file = Join-Path $out "$name.csv"
    $body = @{ search = "search $($queries[$name])"; output_mode = 'csv'; preview = 'false'; earliest_time = "$from"; latest_time = "$to" }
    try {
      Invoke-WebRequest "$BaseUrl/services/search/jobs/export" -Method Post -Headers $headers -Body $body -OutFile $file -UseBasicParsing -TimeoutSec 120
    } catch {
      $code = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { 0 }
      if ($code -eq 401) { throw 'Splunk rejected the login. Use the same username and password as Splunk Web.' }
      if ($code -eq 0)   { throw "Could not reach Splunk at $BaseUrl. Start the lab first: lab\start-lab.ps1" }
      throw "Splunk returned HTTP $code for '$name'."
    }
    $rows = if (Test-Path $file) { @(Import-Csv $file).Count } else { 0 }
    if ($name -eq '07_left_out_count') {
      $leftOut = if ($rows) { [int](Import-Csv $file | Select-Object -First 1).count } else { 0 }
      Remove-Item $file -ErrorAction SilentlyContinue
      continue
    }
    $files += [ordered]@{ file = "$name.csv"; rows = $rows; sha256 = $(if (Test-Path $file) { (Get-FileHash $file -Algorithm SHA256).Hash }); search = $queries[$name] }
    Write-Host ('{0,-20} {1,6} rows' -f $name, $rows)
  }
} catch {
  # Never leave a partial export that could be mistaken for the full evidence.
  Remove-Item $out -Recurse -Force
  throw
}

[ordered]@{
  case = $Case
  collected_utc = (Get-Date).ToUniversalTime().ToString('s') + 'Z'
  window_start_utc = $Start.ToUniversalTime().ToString('s') + 'Z'
  window_end_utc = $End.ToUniversalTime().ToString('s') + 'Z'
  simulation_source_events_left_out = $leftOut
  files = $files
} | ConvertTo-Json -Depth 4 | Out-File (Join-Path $out 'manifest.json') -Encoding utf8

$proc = $files | Where-Object { $_.file -eq '02_processes.csv' }
if (-not $proc.rows) { Write-Warning 'No process events in this window. Check the run time, or try -Minutes 60.' }
Write-Host "`nEvidence saved to $out"
