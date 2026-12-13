@echo off
rem Runs the server or one of its commands (setup-code, privilege-key,
rem reset-panel-password, service ...) with the bundled Node runtime.
"%~dp0node.exe" "%~dp0app\src\main.ts" %*
