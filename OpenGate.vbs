Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")

appDir = fso.GetParentFolderName(WScript.ScriptFullName)
guiScript = fso.BuildPath(appDir, "gui.py")

pythonwExe = shell.ExpandEnvironmentStrings("%LocalAppData%") & "\Programs\Python\Python312\pythonw.exe"
If Not fso.FileExists(pythonwExe) Then
    pythonwExe = "pythonw.exe"
End If

shell.CurrentDirectory = appDir
shell.Run Chr(34) & pythonwExe & Chr(34) & " " & Chr(34) & guiScript & Chr(34), 0, False
