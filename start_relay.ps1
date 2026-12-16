# OpenRouter relay (openrouter_relay.py) — start / stop / status on the Windows host.
#
# The EDR console on the Kali VM reaches the model only through this relay
# (OPENROUTER_BASE=http://192.168.40.1:8080). A relay started from a terminal or by
# an app dies with that session, and the next assessment then runs without a model.
# This launcher starts it as a process of its own (created through WMI, so it is
# not a child of this shell) that keeps running until you stop it or Windows
# reboots. A scheduled task named EDR-OpenRouter-Relay runs it again at every logon.
#
#   .\start_relay.ps1                 # is it running?
#   .\start_relay.ps1 -Action start   # start it (no-op if already running)
#   .\start_relay.ps1 -Action stop
#   .\start_relay.ps1 -Action restart
#   .\start_relay.ps1 -Action install # create the logon task (Unregister-ScheduledTask removes it)
#
# -Show 0 = no window (default), 7 = minimized window in the taskbar.
param(
    [ValidateSet('status', 'start', 'stop', 'restart', 'install')][string]$Action = 'status',
    [int]$Show = 0
)
$ErrorActionPreference = 'Stop'
$Root = $PSScriptRoot
$TaskName = 'EDR-OpenRouter-Relay'

function Get-Relay {
    Get-CimInstance Win32_Process -Filter "Name='python.exe'" |
        Where-Object { $_.CommandLine -like '*openrouter_relay.py*' }
}

function Start-Relay {
    $python = (& python -c 'import sys; print(sys.executable)').Trim()
    $cmd = '"{0}" "{1}"' -f $python, (Join-Path $Root 'openrouter_relay.py')
    $startup = New-CimInstance -ClassName Win32_ProcessStartup -ClientOnly -Property @{ ShowWindow = [uint16]$Show }
    $r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
        CommandLine               = $cmd
        CurrentDirectory          = $Root
        ProcessStartupInformation = $startup
    }
    if ($r.ReturnValue -ne 0) { throw "WMI could not create the process (return value $($r.ReturnValue))" }
    "relay started, pid=$($r.ProcessId) (listens on 0.0.0.0:8080)"
}

switch ($Action) {
    'status' {
        $p = Get-Relay
        if ($p) { $p | ForEach-Object { "relay running, pid=$($_.ProcessId) parent=$($_.ParentProcessId)" } }
        else { 'relay NOT running  (start it: .\start_relay.ps1 -Action start)' }
        $l = netstat -ano | Select-String ':8080\s.*LISTENING'
        if ($l) { $l | ForEach-Object { "listening: $($_.Line.Trim())" } } else { 'nothing listening on 8080' }
    }
    'start' {
        if (Get-Relay) { Get-Relay | ForEach-Object { "relay already running, pid=$($_.ProcessId)" } }
        else { Start-Relay }
    }
    'stop' {
        $p = Get-Relay
        if (-not $p) { 'relay not running' }
        else { $p | ForEach-Object { "stopping pid=$($_.ProcessId)"; Stop-Process -Id $_.ProcessId -Force } }
    }
    'restart' {
        $p = Get-Relay
        if ($p) { $p | ForEach-Object { "stopping pid=$($_.ProcessId)"; Stop-Process -Id $_.ProcessId -Force } }
        Start-Sleep -Milliseconds 800
        Start-Relay
    }
    'install' {
        $script = Join-Path $Root 'start_relay.ps1'
        $args_ = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -Action start' -f $script
        $taskAction = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $args_ -WorkingDirectory $Root
        $trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
            -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
        Register-ScheduledTask -TaskName $TaskName -Action $taskAction -Trigger $trigger -Settings $settings `
            -Description 'Starts the OpenRouter relay (openrouter_relay.py) needed by the EDR console.' -Force | Out-Null
        "logon task '$TaskName' installed (remove: Unregister-ScheduledTask -TaskName $TaskName)"
    }
}
