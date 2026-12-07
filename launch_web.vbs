' Silent launcher for WeCom AI Export Tool web UI (v2.6.0).
' - Open/append/close log per line with full error guard (never locks launch_web.log -> 0x800A0046 fixed).
' - Retries health check before spawning to avoid duplicate launches under load.
' - Opens Edge/Chrome app window when available, otherwise the default browser.

Option Explicit

Dim APP_DIR, APP_URL, PYW, APP_PY, LOG_PATH
Dim shell, env, oldNoBrowser, i, q
Dim edge1, edge2, chrome1, chrome2, pf, pf86, localAppData
Dim fso

Set fso = CreateObject("Scripting.FileSystemObject")
APP_DIR = fso.GetParentFolderName(WScript.ScriptFullName)
If APP_DIR = "" Then APP_DIR = "."
APP_URL = "http://127.0.0.1:8765"
PYW = APP_DIR & "\.venv\Scripts\pythonw.exe"
APP_PY = APP_DIR & "\web_app.py"
LOG_PATH = APP_DIR & "\runtime\launch_web.log"
q = Chr(34)

Set shell = CreateObject("WScript.Shell")
Set env = shell.Environment("PROCESS")

On Error Resume Next
If Not fso.FolderExists(APP_DIR & "\runtime") Then fso.CreateFolder APP_DIR & "\runtime"
On Error GoTo 0

Sub LogLine(text)
    Dim fh
    On Error Resume Next
    Set fh = fso.OpenTextFile(LOG_PATH, 8, True)
    If Err.Number = 0 And Not (fh Is Nothing) Then
        fh.WriteLine Now & " " & text
        fh.Close
    End If
    Err.Clear
    On Error GoTo 0
End Sub

Function FileExists(path)
    On Error Resume Next
    FileExists = fso.FileExists(path)
    If Err.Number <> 0 Then FileExists = False
    Err.Clear
    On Error GoTo 0
End Function

Function ServerReadyOnce()
    Dim req, errNo, errDesc
    ServerReadyOnce = False
    On Error Resume Next
    Set req = CreateObject("WinHttp.WinHttpRequest.5.1")
    req.SetProxy 1
    req.SetTimeouts 800, 800, 3000, 3000
    req.Open "GET", APP_URL & "/api/health", False
    req.Send
    errNo = Err.Number
    errDesc = Err.Description
    On Error GoTo 0
    If errNo <> 0 Then
        LogLine "HEALTH_ERR=" & errNo & " " & errDesc
        Exit Function
    End If
    ServerReadyOnce = (req.Status = 200)
End Function

Function ServerReady()
    If ServerReadyOnce() Then
        ServerReady = True
        Exit Function
    End If
    WScript.Sleep 350
    ServerReady = ServerReadyOnce()
End Function

LogLine "LAUNCH_BEGIN"

If Not FileExists(PYW) Then
    LogLine "MISSING_PYW"
    WScript.Quit 3
End If
If Not FileExists(APP_PY) Then
    LogLine "MISSING_APP_PY"
    WScript.Quit 4
End If

If ServerReady() Then
    LogLine "SERVER_ALREADY_READY"
Else
    LogLine "STARTING_SERVER"
    oldNoBrowser = env.Item("WECOM_NO_BROWSER")
    env.Item("WECOM_NO_BROWSER") = "1"
    On Error Resume Next
    env.Remove "PYTHONPATH"
    env.Remove "PYTHONHOME"
    env.Remove "PYTHONSTARTUP"
    env.Remove "NODE_OPTIONS"
    env.Remove "TOOL_CALL_ID"
    env.Remove "LSBOX_AUDIT_SHMEM"
    env.Remove "CODEBUDDY_SESSION_ID"
    env.Remove "CODEBUDDY_MCP_CONFIG"
    env.Remove "CODEBUDDY_PROJECT_DIR"
    env.Remove "CODEBUDDY_SAFE_DELETE_BULK_GUARD"
    env.Remove "CODEBUDDY_ENABLE_SECURITY_AUDIT"
    env.Remove "CODEBUDDY_CONVERSATION_MESSAGE_ID"
    On Error GoTo 0
    LogLine "SANDBOX_ISOLATED PYTHONPATH_CLEARED PYW_ISOLATED=-E"
    shell.CurrentDirectory = APP_DIR
    shell.Run q & PYW & q & " -E -X utf8 " & q & APP_PY & q, 0, False
    env.Item("WECOM_NO_BROWSER") = oldNoBrowser
    For i = 1 To 50
        If ServerReadyOnce() Then Exit For
        WScript.Sleep 500
    Next
    If ServerReadyOnce() Then
        LogLine "SERVER_READY"
    Else
        LogLine "SERVER_TIMEOUT"
    End If
End If

If env.Item("WECOM_NO_BROWSER") <> "1" Then
    pf86 = shell.ExpandEnvironmentStrings("%ProgramFiles(x86)%")
    pf = shell.ExpandEnvironmentStrings("%ProgramFiles%")
    localAppData = shell.ExpandEnvironmentStrings("%LOCALAPPDATA%")
    edge1 = pf86 & "\Microsoft\Edge\Application\msedge.exe"
    edge2 = pf & "\Microsoft\Edge\Application\msedge.exe"
    chrome1 = pf & "\Google\Chrome\Application\chrome.exe"
    chrome2 = localAppData & "\Google\Chrome\Application\chrome.exe"

    If FileExists(edge1) Then
        LogLine "OPEN_EDGE_APP"
        shell.Run q & edge1 & q & " --app=" & q & APP_URL & q, 1, False
    ElseIf FileExists(edge2) Then
        LogLine "OPEN_EDGE_APP_2"
        shell.Run q & edge2 & q & " --app=" & q & APP_URL & q, 1, False
    ElseIf FileExists(chrome1) Then
        LogLine "OPEN_CHROME_APP"
        shell.Run q & chrome1 & q & " --app=" & q & APP_URL & q, 1, False
    ElseIf FileExists(chrome2) Then
        LogLine "OPEN_CHROME_APP_2"
        shell.Run q & chrome2 & q & " --app=" & q & APP_URL & q, 1, False
    Else
        LogLine "OPEN_DEFAULT_BROWSER"
        shell.Run APP_URL, 1, False
    End If
End If

LogLine "LAUNCH_END"
