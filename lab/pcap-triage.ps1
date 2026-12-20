<#
.SYNOPSIS
  Pull the routine facts out of a PCAP with tshark, ready for you to investigate.

.DESCRIPTION
  Collects only. It does not judge what is malicious. It never extracts files from the capture, so nothing
  harmful is written to disk. Packet times are UTC.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File lab\pcap-triage.ps1 C:\Cases\case01\capture.pcap
#>
param(
  [Parameter(Mandatory)][string]$Pcap,
  [string]$Case = 'case-01',
  [string]$Tshark = 'C:\Program Files\Wireshark\tshark.exe'
)
$ErrorActionPreference = 'Stop'
if ($Case -notmatch '^[a-z0-9-]+$') { throw 'Case may only contain a-z, 0-9 and hyphens.' }
if (-not (Test-Path $Tshark)) { throw "tshark not found at $Tshark" }
$file = (Resolve-Path -LiteralPath $Pcap).Path
$out = Join-Path (Split-Path $PSScriptRoot -Parent) "cases\evidence\$Case-pcap-$((Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss'))"
New-Item -ItemType Directory $out | Out-Null
$env:TZ = 'UTC'

function Save-Fields([string]$Name, [string]$Filter, [string[]]$Fields) {
  $a = @('-n', '-r', $file, '-Y', $Filter, '-T', 'fields', '-E', 'header=y', '-E', 'separator=,', '-E', 'quote=d', '-E', 'occurrence=a')
  foreach ($f in @('frame.time_epoch', 'ip.src', 'ip.dst') + $Fields) { $a += '-e', $f }
  $rows = @(& $Tshark @a)
  if ($LASTEXITCODE) { throw "tshark failed on $Name" }
  $rows = @($rows | ConvertFrom-Csv | ForEach-Object {
    $epoch = [double]::Parse($_.'frame.time_epoch', [Globalization.CultureInfo]::InvariantCulture)
    $_.'frame.time_epoch' = [DateTimeOffset]::FromUnixTimeMilliseconds([long]($epoch * 1000)).UtcDateTime.ToString('yyyy-MM-dd HH:mm:ss.fff')
    $_ } | Select-Object @{n='time_utc'; e={$_.'frame.time_epoch'}}, * -ExcludeProperty 'frame.time_epoch')
  if ($rows.Count) { $rows | Export-Csv (Join-Path $out "$Name.csv") -NoTypeInformation -Encoding UTF8 }
  Write-Host ('{0,-18} {1,6} rows' -f $Name, $rows.Count)
}

try {
  & $Tshark -n -q -r $file -z io,phs | Out-File (Join-Path $out '01_protocols.txt') -Encoding utf8
  if ($LASTEXITCODE) { throw 'tshark could not read this file. Is it a PCAP, and has it been unzipped?' }
  & $Tshark -n -q -r $file -z conv,ip | Out-File (Join-Path $out '02_conversations.txt') -Encoding utf8
  if ($LASTEXITCODE) { throw 'tshark failed on conversations' }
  Save-Fields '03_dhcp'         'dhcp.option.hostname'          @('dhcp.option.hostname', 'dhcp.hw.mac_addr', 'dhcp.option.requested_ip_address')
  Save-Fields '04_netbios'      'nbns'                          @('nbns.name')
  Save-Fields '05_kerberos'     'kerberos.CNameString'          @('kerberos.CNameString', 'kerberos.realm')
  Save-Fields '06_dns'          'dns && !mdns && !llmnr'        @('dns.flags.response', 'dns.qry.name', 'dns.a')
  Save-Fields '07_http'         'http.request || http.response' @('tcp.dstport', 'http.request.method', 'http.host', 'http.request.uri', 'http.user_agent', 'http.response.code', 'http.content_type')
  Save-Fields '08_tls_names'    'tls.handshake.type == 1'       @('tcp.dstport', 'tls.handshake.extensions_server_name')
  Save-Fields '09_connections'  'tcp.flags.syn == 1 && tcp.flags.ack == 0' @('tcp.dstport')
} catch {
  Remove-Item $out -Recurse -Force   # never leave a partial result that looks complete
  throw
}
[ordered]@{ case = $Case; pcap = (Split-Path $file -Leaf); sha256 = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
  collected_utc = (Get-Date).ToUniversalTime().ToString('s') + 'Z' } | ConvertTo-Json | Out-File (Join-Path $out 'manifest.json') -Encoding utf8
Write-Host "`nSaved to $out"
