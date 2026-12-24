@echo off
rem FileGuardian launcher: avoids the Microsoft Store "python.exe" alias that does nothing.
rem Usage:  guardian.cmd serve   |   guardian.cmd watch   |   guardian.cmd status  ...
setlocal
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 "%~dp0guardian.py" %*
  exit /b %errorlevel%
)
for %%P in ("D:\Program Files\python\python311\python.exe" "D:\Program Files\python\python314\python.exe") do (
  if exist "%%~P" (
    "%%~P" "%~dp0guardian.py" %*
    exit /b %errorlevel%
  )
)
python "%~dp0guardian.py" %*
exit /b %errorlevel%
