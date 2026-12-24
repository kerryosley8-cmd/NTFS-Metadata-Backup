@echo off
setlocal
set "runtime=%ProgramFiles%\dotnet\dotnet.exe"
if defined ProgramW6432 set "runtime=%ProgramW6432%\dotnet\dotnet.exe"
if not exist "%runtime%" (
  echo Microsoft .NET Desktop Runtime 10 x64 is required.
  pause
  exit /b 1
)
"%runtime%" "%~dp0DiskCenter.dll"
