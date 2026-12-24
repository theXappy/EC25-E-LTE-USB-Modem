@echo off
rem Wireshark extcap launcher for scat_extcap.py.
rem
rem It needs a Python with SCAT (signalcat) and pyserial installed. If a plain
rem "python" on PATH has them, this works as-is. To point at a specific venv,
rem set SCAT_PYTHON once (persists across reboots):
rem    setx SCAT_PYTHON "C:\path\to\.venv\Scripts\python.exe"
rem -I isolates the interpreter, -u makes the pipe to Wireshark unbuffered.
if defined SCAT_PYTHON (
  "%SCAT_PYTHON%" -I -u "%~dp0scat_extcap.py" %*
) else (
  python -I -u "%~dp0scat_extcap.py" %*
)
