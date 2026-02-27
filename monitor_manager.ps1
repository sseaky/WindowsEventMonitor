# --- Auto-discover Python Path ---
# powershell -ExecutionPolicy Bypass -File .\monitor_manager.ps1
# powershell -ExecutionPolicy Bypass -File .\monitor_manager.ps1 clean
$PythonPath = Get-Command python.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
if (-not $PythonPath) {
    $SearchPaths = @(
        "$env:LocalAppData\Programs\Python\Python311\python.exe",
        "$env:LocalAppData\Programs\Python\Python312\python.exe",
        "$env:ProgramFiles\Python311\python.exe",
        "$env:ProgramFiles\Python312\python.exe"
    )
    foreach ($Path in $SearchPaths) { if (Test-Path $Path) { $PythonPath = $Path; break } }
}

if (-not $PythonPath) {
    Write-Error "Python.exe not found. Please install Python or add it to PATH."
    exit
}

# --- Configuration ---
$ScriptPath = Join-Path $PSScriptRoot "windows_event_monitor.py"
$TaskFolder = "EventMonitor"  # 移除前导斜杠，方便 Get-ScheduledTask 匹配

$MonitorTaskMap = @{
    4624 = "Logon_Success"
    4625 = "Logon_Failure"
    4634 = "Logoff"
    1074 = "System_Shutdown_Restart"
    6005 = "System_Start"
    6006 = "System_Stop"
}

function Install-Monitor {
    Write-Host "[*] Deploying monitoring tasks to folder: \$TaskFolder" -ForegroundColor Cyan
    
    foreach ($EID in $MonitorTaskMap.Keys) {
        $FriendlyName = $MonitorTaskMap[$EID]
        $TaskName = "Monitor_$($FriendlyName)_$EID"
        $LogSource = if ($EID -ge 4000) { "Security" } else { "System" }
        
        $Query = "*[System[(EventID=$EID)]]"
        $Subscription = "<QueryList><Query Id='0' Path='$LogSource'><Select Path='$LogSource'>$Query</Select></Query></QueryList>"
        
        $XmlString = "<?xml version='1.0' encoding='UTF-16'?><Task version='1.4' xmlns='http://schemas.microsoft.com/windows/2004/02/mit/task'><RegistrationInfo><Description>Windows Event Monitor - $FriendlyName</Description></RegistrationInfo><Triggers><EventTrigger><Enabled>true</Enabled><Subscription>$([System.Security.SecurityElement]::Escape($Subscription))</Subscription></EventTrigger></Triggers><Principals><Principal id='Author'><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals><Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT72H</ExecutionTimeLimit></Settings><Actions Context='Author'><Exec><Command>$PythonPath</Command><Arguments>""$ScriptPath"" --event $EID</Arguments><WorkingDirectory>$PSScriptRoot</WorkingDirectory></Exec></Actions></Task>"

        try {
            # 使用 \ 前缀确保路径正确
            Register-ScheduledTask -Xml $XmlString -TaskName $TaskName -TaskPath "\$TaskFolder" -Force | Out-Null
            Write-Host "[OK] Registered: \$TaskFolder\$TaskName" -ForegroundColor Green
        } catch {
            Write-Host "[Error] Failed to register $TaskName : $($_.Exception.Message)" -ForegroundColor Red
        }
    }
}

function Uninstall-Monitor {
    Write-Host "[*] Cleaning up tasks in folder: \$TaskFolder ..." -ForegroundColor Yellow
    
    # 尝试直接获取该文件夹下的所有任务并删除
    $Tasks = Get-ScheduledTask -TaskPath "\$TaskFolder\" -ErrorAction SilentlyContinue
    
    if ($null -eq $Tasks) {
        Write-Host "[!] No tasks found in \$TaskFolder." -ForegroundColor Gray
        return
    }

    foreach ($Task in $Tasks) {
        $TName = $Task.TaskName
        try {
            Unregister-ScheduledTask -TaskName $TName -TaskPath "\$TaskFolder\" -Confirm:$false
            Write-Host "[-] Removed: $TName" -ForegroundColor Red
        } catch {
            Write-Host "[Error] Could not remove $TName : $($_.Exception.Message)" -ForegroundColor DarkRed
        }
    }
    
    Write-Host "[OK] Cleanup complete." -ForegroundColor Green
}

# --- Execution Entry Point ---
# 改进参数判定逻辑，支持各种调用方式
if ($args -contains "clean" -or $args[0] -eq "clean") {
    Uninstall-Monitor
} else {
    Install-Monitor
}