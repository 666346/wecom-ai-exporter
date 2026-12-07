#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Windows 企业微信 & 反重力防卡顿系统级优化（一键管理员执行 · v2.6.0）
  1. 扩容 IPv4 TCP/UDP 动态短端口池（16,384 -> 55,535），根治 Event 4266/4231 端口耗尽
  2. 缩短 TcpTimedWaitDelay 至 30s，加速代理与企微连接端口回收
  3. 排除高速变动目录出 Windows Search 索引（可选），杜绝 SearchIndexer 396 MB/5s 扫盘风暴
#>

$ErrorActionPreference = "Stop"
Write-Host "=== 1. 扩容 Windows TCP / UDP 动态短端口池 (10000..65534) ===" -ForegroundColor Cyan
netsh int ipv4 set dynamicport tcp start=10000 num=55535 | Out-Host
netsh int ipv4 set dynamicport udp start=10000 num=55535 | Out-Host

Write-Host "=== 2. 缩短 TcpTimedWaitDelay 至 30 秒 (加速 TimeWait 回收) ===" -ForegroundColor Cyan
$regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
New-ItemProperty -Path $regPath -Name "TcpTimedWaitDelay" -PropertyType DWord -Value 30 -Force | Out-Null
New-ItemProperty -Path $regPath -Name "MaxUserPort" -PropertyType DWord -Value 65534 -Force | Out-Null

Write-Host "=== 3. 当前生效端口范围核查 ===" -ForegroundColor Green
netsh int ipv4 show dynamicport tcp | Out-Host
netsh int ipv4 show dynamicport udp | Out-Host
Get-ItemProperty $regPath | Select-Object TcpTimedWaitDelay, MaxUserPort | Format-List | Out-Host

Write-Host "=== 4. 建议同步完成的 2 项防卡顿白名单（防 SearchIndexer / 杀软扫盘风暴） ===" -ForegroundColor Yellow
Write-Host "  - Windows 搜索索引排除目录：控制面板 -> 索引选项 -> 修改 -> 取消勾选以下高频变动目录（或添加到排除）"
Write-Host "      1) <项目目录>\decrypt"
Write-Host "      2) <项目目录>\runtime"
Write-Host "      3) <你的 AI 在办项目根目录>（例如 Documents\反重力）"
Write-Host "  - 杀毒软件（如火绒/Defender）信任区：把 <项目目录>\decrypt 与 <项目目录>\runtime 加入排除项"
Write-Host "  - 企业微信：平时用 tools\启动企业微信_防卡顿无GPU加速版.lnk 启动，可大幅减少显卡 141 超时重置"
Write-Host ""
Write-Host "完成！TCP/UDP 端口扩容立即生效，TcpTimedWaitDelay 在下次重启电脑后完全生效。" -ForegroundColor Green
Pause
