#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Windows 企业微信 & 反重力防卡顿系统级一键修复（管理员执行 · v4.1.2）
  1. 修复企业微信安装目录（含迁移到 D:\旧软件迁移\WXWork）缺失 ALL APPLICATION PACKAGES 权限
     -> 根治 CEF 日志 sandbox_win.cc(852) 0x5 拒绝访问 / 100% 白屏与内置网页进程崩溃
  2. 自动将高频变动目录移出 Windows Search 索引范围（ISearchCrawlScopeManager COM API）
     -> 根治 SearchIndexer.exe 百 GB 级全盘扫描风暴
  3. 扩容 IPv4 TCP/UDP 动态短端口池（16,384 -> 55,535）并缩短 TcpTimedWaitDelay 至 30s
     -> 根治代理回环 + 多进程连接导致的端口紧张与卡顿
  4. 清理超过 1 天的企业微信历史卡顿转储（caton_dump3\*.dmp），释放 C 盘空间
  5. 自动复核各项结果（WXWorkWeb.exe ACL / Windows Search 包含状态 / 端口范围）
#>

$ErrorActionPreference = "Continue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

Write-Host ""
Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "  企业微信 & 反重力系统级防卡顿一键修复 (v4.1.2)" -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host ""

# ------------------------------------------------------------------
# 1. 修复企业微信安装目录 AppContainer / Sandbox NTFS 权限 (0x5 白屏根治)
# ------------------------------------------------------------------
Write-Host "=== [1/4] 修复企业微信安装目录 AppContainer 沙盒权限 (防 0x5 白屏崩溃) ===" -ForegroundColor Cyan
$wxCandidates = @(
    "D:\旧软件迁移\WXWork",
    "C:\Program Files (x86)\WXWork",
    "C:\Program Files\WXWork"
)
# 自动从当前或注册表定位真实安装目录
try {
    $regInstall = (Get-ItemProperty "HKCU:\Software\Tencent\WXWork" -ErrorAction SilentlyContinue).InstallPath
    if ($regInstall -and (Test-Path $regInstall) -and ($wxCandidates -notcontains $regInstall)) {
        $wxCandidates = @($regInstall) + $wxCandidates
    }
} catch {}

$fixedWxDirs = @()
foreach ($wxDir in $wxCandidates) {
    if (Test-Path $wxDir) {
        Write-Host "  -> 正在为 $wxDir 递归授予 ALL APPLICATION PACKAGES (RX) 权限..." -ForegroundColor White
        & icacls $wxDir /grant "*S-1-15-2-1:(OI)(CI)(RX)" /grant "*S-1-15-2-2:(OI)(CI)(RX)" /T /C /Q | Out-Null
        $fixedWxDirs += $wxDir
        Write-Host "  [OK] 已完成权限补齐：$wxDir" -ForegroundColor Green
    }
}
if ($fixedWxDirs.Count -eq 0) {
    Write-Host "  [跳过] 未在常见路径发现企业微信安装目录。" -ForegroundColor Yellow
}

# ------------------------------------------------------------------
# 2. 自动排除高频变动目录出 Windows Search 索引 (根治 SearchIndexer 100GB+ 风暴)
# ------------------------------------------------------------------
Write-Host ""
Write-Host "=== [2/4] 自动排除企微与反重力目录出 Windows Search 索引 ===" -ForegroundColor Cyan
$userProfile = $env:USERPROFILE
$excludeDirs = @(
    (Join-Path $userProfile "Documents\WXWork"),
    (Join-Path $userProfile "Documents\反重力"),
    (Join-Path $userProfile "AppData\Roaming\Tencent\WXWork"),
    (Split-Path -Parent $PSScriptRoot)
)

$wsearchCode = @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

[ComImport, Guid("AB310581-AC80-11D1-8DF3-00C04FB6EF69"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface ISearchManagerFix {
    void GetIndexerVersionStr([MarshalAs(UnmanagedType.LPWStr)] out string ppszVersionString);
    void GetIndexerVersion(out uint pdwMajor, out uint pdwMinor);
    IntPtr GetParameter([MarshalAs(UnmanagedType.LPWStr)] string pszName);
    void SetParameter([MarshalAs(UnmanagedType.LPWStr)] string pszName, IntPtr pValue);
    [return: MarshalAs(UnmanagedType.LPWStr)] string get_ProxyName();
    [return: MarshalAs(UnmanagedType.LPWStr)] string get_BypassList();
    void SetProxy(int sUseProxy, int fLocalByPassProxy, uint dwPortNumber, [MarshalAs(UnmanagedType.LPWStr)] string pszProxyName, [MarshalAs(UnmanagedType.LPWStr)] string pszByPassList);
    [return: MarshalAs(UnmanagedType.Interface)] ISearchCatalogManagerFix GetCatalog([MarshalAs(UnmanagedType.LPWStr)] string pszCatalog);
}

[ComImport, Guid("AB310581-AC80-11D1-8DF3-00C04FB6EF50"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface ISearchCatalogManagerFix {
    [return: MarshalAs(UnmanagedType.LPWStr)] string get_Name();
    IntPtr GetParameter([MarshalAs(UnmanagedType.LPWStr)] string pszName);
    void SetParameter([MarshalAs(UnmanagedType.LPWStr)] string pszName, IntPtr pValue);
    void GetCatalogStatus(out int pStatus, out int pPausedReason);
    void Reset();
    void Reindex();
    void ReindexMatchingURLs([MarshalAs(UnmanagedType.LPWStr)] string pszPattern);
    void ReindexSearchRoot([MarshalAs(UnmanagedType.LPWStr)] string pszRootURL);
    uint get_ConnectTimeout();
    void put_ConnectTimeout(uint dwConnectTimeout);
    uint get_DataTimeout();
    void put_DataTimeout(uint dwDataTimeout);
    int NumberOfItems();
    void NumberOfItemsToIndex(out int plIncrementalCount, out int plNotificationQueue, out int plHighPriorityQueue);
    [return: MarshalAs(UnmanagedType.LPWStr)] string URLBeingIndexed();
    uint GetURLIndexingState([MarshalAs(UnmanagedType.LPWStr)] string pszURL);
    [return: MarshalAs(UnmanagedType.Interface)] object GetPersistentItemsChangedSink();
    void RegisterViewForNotification([MarshalAs(UnmanagedType.LPWStr)] string pszView, object pViewChangedSink, out uint pdwRegistrationCookie);
    void GetItemsChangedSink(object pIScrawlNotify, ref Guid riid, out IntPtr ppv, out Guid pGUIDCatalogResetSignature, out Guid pGUIDCheckPointSignature, out uint pdwLastCheckPointNumber);
    void UnregisterViewForNotification(uint dwCookie);
    void SetExtensionClusion([MarshalAs(UnmanagedType.LPWStr)] string pszExtension, int fExclude);
    [return: MarshalAs(UnmanagedType.Interface)] object EnumerateExcludedExtensions();
    [return: MarshalAs(UnmanagedType.Interface)] object GetQueryHelper();
    void put_DiacriticSensitivity(int fDiacriticSensitive);
    int get_DiacriticSensitivity();
    [return: MarshalAs(UnmanagedType.Interface)] ISearchCrawlScopeManagerFix GetCrawlScopeManager();
}

[ComImport, Guid("AB310581-AC80-11D1-8DF3-00C04FB6EF55"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface ISearchCrawlScopeManagerFix {
    void AddDefaultScopeRule([MarshalAs(UnmanagedType.LPWStr)] string pszURL, int fInclude, uint fFollowFlags);
    void AddRoot(object pSearchRoot);
    void RemoveRoot([MarshalAs(UnmanagedType.LPWStr)] string pszURL);
    [return: MarshalAs(UnmanagedType.Interface)] object EnumerateRoots();
    void AddHierarchicalScope([MarshalAs(UnmanagedType.LPWStr)] string pszURL, int fInclude, int fDefault, int fOverrideChildren);
    void AddUserScopeRule([MarshalAs(UnmanagedType.LPWStr)] string pszURL, int fInclude, int fOverrideChildren, uint fFollowFlags);
    void RemoveScopeRule([MarshalAs(UnmanagedType.LPWStr)] string pszRule);
    [return: MarshalAs(UnmanagedType.Interface)] object EnumerateScopeRules();
    int HasParentScopeRule([MarshalAs(UnmanagedType.LPWStr)] string pszURL);
    int HasChildScopeRule([MarshalAs(UnmanagedType.LPWStr)] string pszURL);
    int IncludedInCrawlScope([MarshalAs(UnmanagedType.LPWStr)] string pszURL);
    void IncludedInCrawlScopeEx([MarshalAs(UnmanagedType.LPWStr)] string pszURL, out int pfIsIncluded, out int pReason);
    void RevertToDefaultScopes();
    void SaveAll();
    [return: MarshalAs(UnmanagedType.LPWStr)] string GetParentScopeVersionId([MarshalAs(UnmanagedType.LPWStr)] string pszURL);
    void RemoveDefaultScopeRule([MarshalAs(UnmanagedType.LPWStr)] string pszURL);
}

public static class WSearchExcluder {
    public static string ExcludeDirs(string[] dirs) {
        var t = Type.GetTypeFromCLSID(new Guid("7D096C5F-AC08-4F1F-BEB7-5C22C517CE39"));
        var mgr = (ISearchManagerFix)Activator.CreateInstance(t);
        var cat = mgr.GetCatalog("SystemIndex");
        var csm = cat.GetCrawlScopeManager();
        var sb = new System.Text.StringBuilder();
        foreach (var raw in dirs) {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            string clean = raw.TrimEnd('\\', '/');
            string ruleUrl = "file:///" + clean + "\\*";
            string probeUrl = "file:///" + clean + "\\";
            int before = csm.IncludedInCrawlScope(probeUrl);
            csm.AddUserScopeRule(ruleUrl, 0, 1, 0);
            int after = csm.IncludedInCrawlScope(probeUrl);
            sb.AppendLine(string.Format("  [OK] {0}  (索引状态: {1} -> {2})", clean, before == 1 ? "已索引" : "未索引", after == 1 ? "仍索引" : "已排除"));
        }
        csm.SaveAll();
        return sb.ToString();
    }
}
"@

try {
    if (-not ("WSearchExcluder" -as [type])) {
        Add-Type -TypeDefinition $wsearchCode -ErrorAction Stop
    }
    $existingExcludes = @($excludeDirs | Where-Object { Test-Path $_ })
    if ($existingExcludes.Count -gt 0) {
        $wsOut = [WSearchExcluder]::ExcludeDirs($existingExcludes)
        Write-Host $wsOut -ForegroundColor Green
    } else {
        Write-Host "  [跳过] 未检测到待排除目录。" -ForegroundColor Yellow
    }
} catch {
    Write-Host "  [提示] Windows Search 服务未运行或 COM 接口暂不可用：$($_.Exception.Message)" -ForegroundColor Yellow
    Write-Host "  可手动打开：控制面板 -> 索引选项 -> 修改 -> 取消勾选 Documents\WXWork 与 Documents\反重力" -ForegroundColor Yellow
}

# ------------------------------------------------------------------
# 3. 扩容 IPv4 TCP / UDP 动态短端口池 & 缩短 TcpTimedWaitDelay
# ------------------------------------------------------------------
Write-Host "=== [3/4] 扩容 Windows TCP / UDP 动态短端口池 (10000..65534) ===" -ForegroundColor Cyan
netsh int ipv4 set dynamicport tcp start=10000 num=55535 | Out-Host
netsh int ipv4 set dynamicport udp start=10000 num=55535 | Out-Host

$regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
New-ItemProperty -Path $regPath -Name "TcpTimedWaitDelay" -PropertyType DWord -Value 30 -Force | Out-Null
New-ItemProperty -Path $regPath -Name "MaxUserPort" -PropertyType DWord -Value 65534 -Force | Out-Null
Write-Host "  [OK] 已设置 TcpTimedWaitDelay=30s, MaxUserPort=65534" -ForegroundColor Green

# ------------------------------------------------------------------
# 4. 清理超过 1 天的企业微信卡顿转储文件 (caton_dump3)
# ------------------------------------------------------------------
Write-Host ""
Write-Host "=== [4/4] 清理企业微信历史卡顿转储 (caton_dump3，绝不碰聊天数据) ===" -ForegroundColor Cyan
$dumpRoot = Join-Path $env:APPDATA "Tencent\WXWork\Log\caton_dump3"
if (Test-Path $dumpRoot) {
    $cutoff = (Get-Date).AddDays(-1)
    $oldDumps = @(Get-ChildItem -Path $dumpRoot -Recurse -File -Filter "*.dmp" -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt $cutoff })
    $freedBytes = ($oldDumps | Measure-Object -Property Length -Sum).Sum
    if ($oldDumps.Count -gt 0) {
        $oldDumps | Remove-Item -Force -ErrorAction SilentlyContinue
        Write-Host ("  [OK] 已清理 {0} 个旧卡顿 dump，释放 {1:N1} MB" -f $oldDumps.Count, ($freedBytes / 1MB)) -ForegroundColor Green
    } else {
        Write-Host "  [OK] 无超过 1 天的旧 dump 文件。" -ForegroundColor Green
    }
} else {
    Write-Host "  [跳过] 未发现 caton_dump3 目录。" -ForegroundColor Yellow
}

# ------------------------------------------------------------------
# 5. 最终核查输出
# ------------------------------------------------------------------
Write-Host ""
Write-Host "=== 修复后现场复核 ===" -ForegroundColor Green
foreach ($wxDir in $fixedWxDirs) {
    $webExe = Get-ChildItem -Path $wxDir -Recurse -Filter "WXWorkWeb.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($webExe) {
        $aclLine = (& icacls $webExe.FullName) | Select-String -Pattern "ALL APPLICATION PACKAGES|S-1-15-2-1"
        if ($aclLine) {
            Write-Host "  [PASS] WXWorkWeb.exe 沙盒权限正常：$($webExe.FullName)" -ForegroundColor Green
        } else {
            Write-Host "  [WARN] 未检测到 ALL APPLICATION PACKAGES：$($webExe.FullName)" -ForegroundColor Yellow
        }
    }
}
netsh int ipv4 show dynamicport tcp | Select-String -Pattern "Start|Number|启动|端口数" | Out-Host
netsh int ipv4 show dynamicport udp | Select-String -Pattern "Start|Number|启动|端口数" | Out-Host
Get-ItemProperty $regPath | Select-Object TcpTimedWaitDelay, MaxUserPort | Format-List | Out-Host

Write-Host "=================================================================" -ForegroundColor Green
Write-Host "  全部修复完成！请完全退出并重新打开一次企业微信使其立刻生效。" -ForegroundColor Green
Write-Host "  同时建议在火绒「病毒查杀 -> 信任区」加入：" -ForegroundColor Yellow
Write-Host "    - $userProfile\Documents\WXWork" -ForegroundColor Yellow
Write-Host "    - $userProfile\.gemini" -ForegroundColor Yellow
Write-Host "    - $(Split-Path -Parent $PSScriptRoot)" -ForegroundColor Yellow
Write-Host "=================================================================" -ForegroundColor Green
Pause
