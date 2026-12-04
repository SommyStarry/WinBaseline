@echo off
rem conhost, not Windows Terminal: Terminal ignores -WindowStyle Hidden and leaves an empty window,
rem and closing that window kills the program even in the middle of Apply or Restore.
start "" conhost.exe powershell -NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0WinBaseline.GUI.ps1"
