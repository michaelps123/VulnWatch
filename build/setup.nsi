Unicode true
!include "x64.nsh"
!include "LogicLib.nsh"
Name "VulnWatch Trends v1.0"
OutFile "VulnWatch-Trends-v1.0-Windows-x64.exe"
RequestExecutionLevel user
SetCompressor /SOLID zlib
AutoCloseWindow true
ShowInstDetails show
Caption "Installing VulnWatch Trends for this account"
!define KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\VulnWatchTrendsv1.0"
!define RUN "Software\Microsoft\Windows\CurrentVersion\Run"
!define LINK "VulnWatch Trends v1.0.lnk"
LicenseText "These conditions apply to Microsoft runtime components only. VulnWatch Trends is licensed separately under the MIT License." "I Agree"
LicenseData "runtime-terms.txt"
Page license
Page instfiles
UninstallText "Remove v1.0, its private Python runtime, shortcuts and v1.0 startup. Your shared Library, Watchlists, downloads and backups will stay on this computer. Stop VulnWatch before continuing."
UninstPage uninstConfirm
UninstPage instfiles

!macro guard
  SetShellVarContext current
  StrCpy $INSTDIR "$LOCALAPPDATA\VulnWatchTrends\v1.0"
  System::Call 'kernel32::CreateMutexW(p0,i0,w "Local\VulnWatchInstallv1.0")p.r0?e'
  Pop $1
  StrCmp $1 183 busy
  StrCmp $0 0 busy
  StrCpy $2 "$INSTDIR\runtime\python.exe"
  IfFileExists "$2" probe
  StrCpy $2 "$LOCALAPPDATA\VulnWatchTrends\RC8\runtime\python.exe"
  IfFileExists "$2" probe
  StrCpy $2 "$LOCALAPPDATA\VulnWatchTrends\RC7\runtime\python.exe"
  IfFileExists "$2" probe
  StrCpy $2 "$LOCALAPPDATA\VulnWatchTrends\RC6c\runtime\python.exe"
  IfFileExists "$2" probe
  StrCpy $2 "$LOCALAPPDATA\VulnWatchTrends\RC6b\runtime\python.exe"
  IfFileExists "$2" probe clear
  probe:
  InitPluginsDir
  File "/oname=$PLUGINSDIR\check.py" "payload/app/lifecycle.py"
  nsExec::ExecToStack /TIMEOUT=30000 '"$2" -B "$PLUGINSDIR\check.py"'
  Pop $0
  Pop $1
  StrCmp $0 0 clear
  busy:
  MessageBox MB_OK|MB_ICONSTOP "Cannot confirm VulnWatch is stopped. Wait for backups and refreshes, stop all VulnWatch Trends dashboards and retry." /SD IDOK
  SetErrorLevel 10
  Abort
  clear:
!macroend
Function .onInit
  ${IfNot} ${IsNativeAMD64}
    MessageBox MB_OK|MB_ICONSTOP "Use Windows 11 on an Intel or AMD 64-bit computer." /SD IDOK
    SetErrorLevel 11
    Abort
  ${EndIf}
  ReadRegStr $0 HKCU "${RUN}" "VulnWatchTrendsRC8"
  StrCmp $0 "" +4
  MessageBox MB_OK|MB_ICONSTOP "RC 8 starts at sign-in. In RC 8, open Data Sources & Methodology, disable Automatic Startup and stop VulnWatch. Then run this installer again." /SD IDOK
  SetErrorLevel 12
  Abort
  ReadRegStr $0 HKCU "${RUN}" "VulnWatchTrendsRC7"
  StrCmp $0 "" +4
  MessageBox MB_OK|MB_ICONSTOP "RC 7 starts at sign-in. In RC 7, open Data Sources & Methodology, disable Automatic Startup and stop VulnWatch. Then run this installer again." /SD IDOK
  SetErrorLevel 12
  Abort
  ReadRegStr $0 HKCU "${RUN}" "VulnWatchTrendsRC6"
  StrCmp $0 "" +4
  MessageBox MB_OK|MB_ICONSTOP "Disable Automatic Startup in RC 6 first, then stop it and retry. Your Library stays in place." /SD IDOK
  SetErrorLevel 12
  Abort
  !insertmacro guard
  IfFileExists "$LOCALAPPDATA\VulnWatchTrends\Library\state\settings.json" 0 ready
  MessageBox MB_OKCANCEL|MB_DEFBUTTON2 "v1.0 will reuse your shared Library and refresh schedule. Keep a verified Complete backup before upgrading. Continue?" /SD IDOK IDOK ready
  SetErrorLevel 13
  Abort
  ready:
FunctionEnd
Function un.onInit
  !insertmacro guard
FunctionEnd
Section
  SetOutPath "$INSTDIR"
  File /r "payload/*"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKCU "${KEY}" "DisplayName" "VulnWatch Trends v1.0"
  WriteRegStr HKCU "${KEY}" "DisplayVersion" "1.0.0"
  WriteRegStr HKCU "${KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKCU "${KEY}" "EstimatedSize" ${SIZE}
  WriteRegDWORD HKCU "${KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${KEY}" "NoRepair" 1
  SetOutPath "$INSTDIR\app"
  CreateShortCut "$DESKTOP\${LINK}" "$INSTDIR\runtime\python.exe" '-B -X utf8 "$INSTDIR\app\start.py"'
  CreateShortCut "$SMPROGRAMS\${LINK}" "$INSTDIR\runtime\python.exe" '-B -X utf8 "$INSTDIR\app\start.py"'
  IfSilent done
  Exec '"$INSTDIR\runtime\python.exe" -B -X utf8 "$INSTDIR\app\start.py"'
  done:
SectionEnd
Section "Uninstall"
  ReadRegStr $0 HKCU "${RUN}" "VulnWatchTrendsv1.0"
  StrCmp $0 '"$INSTDIR\runtime\pythonw.exe" -X utf8 "$INSTDIR\app\launch.py" --background' own
  StrCmp $0 '$INSTDIR\runtime\pythonw.exe -X utf8 $INSTDIR\app\launch.py --background' own skip
  own:
  DeleteRegValue HKCU "${RUN}" "VulnWatchTrendsv1.0"
  skip:
  Delete "$DESKTOP\${LINK}"
  Delete "$SMPROGRAMS\${LINK}"
  Delete "$INSTDIR\app\.stop-v1.0"
  ClearErrors
  !include "remove.nsh"
  IfFileExists "$INSTDIR\runtime\python.exe" failed
  IfFileExists "$INSTDIR\app\start.py" failed
  DeleteRegKey HKCU "${KEY}"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  IfFileExists "$LOCALAPPDATA\VulnWatchTrends\Library\*.*" retained
  RMDir "$LOCALAPPDATA\VulnWatchTrends"
  Goto done
  retained:
  MessageBox MB_YESNO|MB_DEFBUTTON2 "Shared data and backups were kept for reinstall or rollback. Open the Library folder for review?" /SD IDNO IDNO done
  ExecShell "open" "$LOCALAPPDATA\VulnWatchTrends\Library"
  Goto done
  failed:
  MessageBox MB_OK|MB_ICONSTOP "Some files are in use. Restart Windows, stop VulnWatch and retry removal." /SD IDOK
  SetErrorLevel 14
  Abort
  done:
SectionEnd
