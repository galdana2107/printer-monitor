<#
  Printer Monitor - local web dashboard for network printers.
  Queries every printer with SNMP (Printer MIB / Host Resources MIB) and optionally PJL (TCP 9100),
  serves a dashboard on http://localhost:<port>/ and opens it in the default browser.
  Lives in OneDrive so it follows the user to every PC. Stops by itself after 2 hours without use.
#>
param([switch]$NoBrowser)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$configPath = Join-Path $root 'printers.json'
$logPath = Join-Path $env:LOCALAPPDATA 'PrinterMonitor\server.log'
New-Item -ItemType Directory -Force (Split-Path $logPath) | Out-Null
function Log($m) { "$(Get-Date -Format s) $m" | Out-File -Append -Encoding utf8 $logPath }

function Get-Config {
    $c = Get-Content $configPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if (-not $c.port) { $c | Add-Member port 8765 -Force }
    if (-not $c.community) { $c | Add-Member community 'public' -Force }
    $c
}
$config = Get-Config
$url = "http://localhost:$($config.port)/"

# Already running (this PC)? just open the page.
try {
    $ping = Invoke-WebRequest -UseBasicParsing -Uri "$($url)api/ping" -TimeoutSec 2
    if ($ping.StatusCode -eq 200) { if (-not $NoBrowser) { Start-Process $url }; return }
} catch {}

Add-Type -Path (Join-Path $root 'PrinterMonitor.cs') -ReferencedAssemblies System.Web.Extensions, System.Core

function Get-IpRange([string]$cidr) {
    $ip, $bits = $cidr.Split('/'); $bits = [int]$bits
    if ($bits -lt 20) { $bits = 20 }   # cap scans at 4096 addresses
    $b = ([Net.IPAddress]::Parse($ip)).GetAddressBytes(); [Array]::Reverse($b)
    $n = [BitConverter]::ToUInt32($b, 0)
    $mask = if ($bits -eq 0) { 0 } else { [uint32]([math]::Pow(2, 32) - [math]::Pow(2, 32 - $bits)) }
    $net = $n -band $mask; $count = [math]::Pow(2, 32 - $bits)
    for ($i = 1; $i -lt $count - 1; $i++) {
        $x = [BitConverter]::GetBytes([uint32]($net + $i)); [Array]::Reverse($x); ([Net.IPAddress]$x).ToString()
    }
}

function Get-LocalSubnets {
    Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.PrefixOrigin -in 'Dhcp', 'Manual' -and $_.PrefixLength -ge 16 -and $_.PrefixLength -le 30 -and
                       $_.InterfaceAlias -notmatch 'vEthernet|Tailscale|VPN|Loopback|VirtualBox|VMware' } |
        ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" }
}

function Get-PrinterTargets {
    $c = Get-Config
    $list = [ordered]@{}
    foreach ($p in $c.printers) { if ($p.ip) { $list[$p.ip] = $p.name } }
    if ($c.includeInstalledPrinters) {
        $ports = @{}
        Get-PrinterPort -ErrorAction SilentlyContinue | Where-Object PrinterHostAddress | ForEach-Object { $ports[$_.Name] = $_.PrinterHostAddress }
        Get-Printer -ErrorAction SilentlyContinue | ForEach-Object {
            $h = $ports[$_.PortName]
            if ($h -and $h -match '^\d+\.\d+\.\d+\.\d+$' -and -not $list.Contains($h)) { $list[$h] = "$($_.Name) (instalada en este equipo)" }
        }
    }
    $list
}

function Send-Response($ctx, [string]$body, [string]$type = 'application/json; charset=utf-8', [int]$code = 200) {
    $bytes = [Text.Encoding]::UTF8.GetBytes($body)
    $ctx.Response.StatusCode = $code
    $ctx.Response.ContentType = $type
    $ctx.Response.Headers['Cache-Control'] = 'no-store'
    $ctx.Response.ContentLength64 = $bytes.Length
    $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
    $ctx.Response.OutputStream.Close()
}

$listener = New-Object Net.HttpListener
$listener.Prefixes.Add($url)
try { $listener.Start() } catch { Log "Cannot start listener: $_"; throw }
Log "Listening on $url (root $root)"
if (-not $NoBrowser) { Start-Process $url }

$idleLimit = [TimeSpan]::FromHours(2)
$lastUse = Get-Date
$running = $true
while ($running -and $listener.IsListening) {
    $async = $listener.BeginGetContext($null, $null)
    while (-not $async.AsyncWaitHandle.WaitOne(5000)) {
        if ((Get-Date) - $lastUse -gt $idleLimit) { Log 'Idle timeout, stopping'; $running = $false; break }
    }
    if (-not $running) { break }
    $ctx = $listener.EndGetContext($async)
    $lastUse = Get-Date
    $path = $ctx.Request.Url.AbsolutePath.ToLower()
    try {
        switch -Regex ($path) {
            '^/$|^/index\.html$' {
                Send-Response $ctx ([IO.File]::ReadAllText((Join-Path $root 'web\index.html'), [Text.Encoding]::UTF8)) 'text/html; charset=utf-8'
            }
            '^/api/ping$' { Send-Response $ctx '{"ok":true}' }
            '^/api/status$' {
                $c = Get-Config
                $t = Get-PrinterTargets
                $ips = [string[]]@($t.Keys); $labels = [string[]]@($t.Values)
                $only = $ctx.Request.QueryString['ip']
                if ($only) { $i = [array]::IndexOf($ips, $only); if ($i -ge 0) { $ips = @($ips[$i]); $labels = @($labels[$i]) } }
                $pjl = $ctx.Request.QueryString['pjl'] -eq '1'
                Send-Response $ctx ([PrinterMonitor.Engine]::QueryAll($ips, $labels, [string]$c.community, $pjl))
            }
            '^/api/config$' {
                if ($ctx.Request.HttpMethod -eq 'POST') {
                    $reader = New-Object IO.StreamReader($ctx.Request.InputStream, [Text.Encoding]::UTF8)
                    $new = $reader.ReadToEnd() | ConvertFrom-Json
                    $c = Get-Config
                    $c.printers = @($new.printers | Where-Object { $_.ip -match '^\d+\.\d+\.\d+\.\d+$' } | ForEach-Object { [pscustomobject]@{ name = [string]$_.name; ip = [string]$_.ip } })
                    if ($new.community) { $c.community = [string]$new.community }
                    ($c | ConvertTo-Json -Depth 5) | Set-Content -Encoding UTF8 $configPath
                    Log "Config saved ($($c.printers.Count) printers)"
                }
                $c = Get-Config
                $local = @(Get-LocalSubnets)
                Send-Response $ctx (@{ community = $c.community; printers = @($c.printers); scanSubnets = @($c.scanSubnets); localSubnets = $local; computer = $env:COMPUTERNAME; user = $env:USERNAME } | ConvertTo-Json -Depth 5 -Compress)
            }
            '^/api/scan$' {
                $c = Get-Config
                $nets = @($c.scanSubnets) + @(Get-LocalSubnets) | Where-Object { $_ } | Select-Object -Unique
                $ips = [string[]]@($nets | ForEach-Object { Get-IpRange $_ } | Select-Object -Unique)
                Log "Scanning $($ips.Count) addresses in $($nets -join ', ')"
                Send-Response $ctx ([PrinterMonitor.Engine]::ScanJson($ips, [string]$c.community, 4000))
            }
            '^/api/stop$' { Send-Response $ctx '{"stopped":true}'; $running = $false }
            default { Send-Response $ctx '{"error":"not found"}' 'application/json' 404 }
        }
    } catch {
        Log "Error on $path : $_"
        try { Send-Response $ctx (@{ error = "$_" } | ConvertTo-Json -Compress) 'application/json' 500 } catch {}
    }
}
$listener.Stop(); $listener.Close()
Log 'Stopped'
