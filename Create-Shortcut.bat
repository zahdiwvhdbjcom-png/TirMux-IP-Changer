@echo off
cd /d "%~dp0"
powershell -NoProfile -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut([Environment]::GetFolderPath('Desktop')+'\TirMux IP Changer.lnk'); $s.TargetPath='%~dp0Run.bat'; $s.WorkingDirectory='%~dp0'; $s.IconLocation='%~dp0app.ico'; $s.Save()"
echo Shortcut created on Desktop.
pause
