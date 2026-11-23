# Printer Monitor

Author: galdana2107

A local web dashboard for the office printer fleet. Polls every configured printer
over SNMP (Printer MIB / Host Resources MIB) and, optionally, PJL over TCP 9100, for
toner/ink levels, paper trays, page counts, alerts and panel status. No external
dependencies or admin rights required.

## How it works

- `Start-PrinterMonitor.ps1` compiles `PrinterMonitor.cs` at runtime (`Add-Type`) and
  starts a local HTTP server at `http://localhost:8765/`, serving `web/index.html`.
- It lives under the user's OneDrive so the same install follows them to any PC.
- Stops itself automatically after 2 hours of no browser activity.

## Configuration

Copy `printers.example.json` to `printers.json` and edit:

- `printers`: array of `{ name, ip }` to monitor.
- `community`: SNMP community string (default `public`).
- `scanSubnets`: CIDR ranges the "Scan network" button searches.
- `includeInstalledPrinters`: also monitor network printers already installed on
  the machine running the dashboard.

`printers.json` is gitignored - it holds this organization's real printer IPs.

## Running it

Double-click the "Printer Monitor" desktop shortcut, or:

```
powershell -NoProfile -ExecutionPolicy Bypass -File Start-PrinterMonitor.ps1
```

## Deployment

Packaged as an Intune Win32 app (see the separate deployment repo/folder): installs
into the signed-in user's OneDrive and creates the desktop shortcut, runs in user
context, detection via a PowerShell script checking `version.txt`.
