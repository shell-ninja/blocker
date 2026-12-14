!include "MUI2.nsh"
!include "x64.nsh"

Name "Blocker"
OutFile "${OUT_FILE}"
InstallDir "$PROGRAMFILES64\Blocker"
InstallDirRegKey HKLM "Software\Blocker" "InstallDir"
RequestExecutionLevel admin

!define MUI_ICON "..\..\src-tauri\icons\icon.ico"
!define MUI_UNICON "..\..\src-tauri\icons\icon.ico"
!define MUI_ABORTWARNING

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN "$INSTDIR\blocker-gui.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Launch Blocker Control Center"
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Section "Blocker Core & GUI" SecMain
  SetOutPath "$INSTDIR"
  ${If} ${RunningX64}
    SetRegView 64
  ${EndIf}

  File "${STAGE_DIR}\blocker-daemon.exe"
  File "${STAGE_DIR}\blocker-gui.exe"
  File /nonfatal "${STAGE_DIR}\WebView2Loader.dll"
  ; GUI Setup Page handles first-run permissions and Lock Ratchet configuration
  File "..\..\src-tauri\icons\icon.ico"

  WriteRegStr HKLM "Software\Blocker" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Run" "BlockerGUI" '"$INSTDIR\blocker-gui.exe"'
  WriteRegStr HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\blocker-gui.exe" "" "$INSTDIR\blocker-gui.exe"
  WriteRegStr HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\blocker-gui.exe" "Path" "$INSTDIR"
  WriteRegStr HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\blocker.exe" "" "$INSTDIR\blocker-gui.exe"
  WriteRegStr HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\blocker.exe" "Path" "$INSTDIR"

  CreateDirectory "$SMPROGRAMS\Blocker"
  CreateShortcut "$SMPROGRAMS\Blocker\Blocker.lnk" "$INSTDIR\blocker-gui.exe" "" "$INSTDIR\icon.ico" 0 SW_SHOWNORMAL "" "Blocker - System DNS & Browser Shield Control Center"
  CreateShortcut "$SMPROGRAMS\Blocker\Uninstall Blocker.lnk" "$INSTDIR\Uninstall.exe" "" "$INSTDIR\icon.ico" 0
  CreateShortcut "$DESKTOP\Blocker.lnk" "$INSTDIR\blocker-gui.exe" "" "$INSTDIR\icon.ico" 0

  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Blocker" "DisplayName" "Blocker - System DNS & Browser Shield"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Blocker" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Blocker" "DisplayIcon" "$INSTDIR\icon.ico"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Blocker" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Blocker" "Publisher" "Shell Ninja"

  ; Register and start LocalSystem Windows Service with generated password if not already configured
  nsExec::ExecToLog '"$INSTDIR\blocker-daemon.exe" install --yes --random-password'
SectionEnd

Section "Uninstall"
  ${If} ${RunningX64}
    SetRegView 64
  ${EndIf}

  ; Authorized uninstall (enforces Lock Ratchet if active)
  nsExec::ExecToLog '"$INSTDIR\blocker-daemon.exe" uninstall'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "Uninstall blocked by Blocker Lock Ratchet (exit $0). Request unlock in Blocker GUI first."
    Abort
  ${EndIf}

  DeleteRegValue HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Run" "BlockerGUI"
  DeleteRegKey HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\blocker-gui.exe"
  DeleteRegKey HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\blocker.exe"
  Delete "$SMPROGRAMS\Blocker\Blocker.lnk"
  Delete "$SMPROGRAMS\Blocker\Uninstall Blocker.lnk"
  RMDir "$SMPROGRAMS\Blocker"
  Delete "$DESKTOP\Blocker.lnk"

  Delete "$INSTDIR\blocker-daemon.exe"
  Delete "$INSTDIR\blocker-gui.exe"
  Delete "$INSTDIR\WebView2Loader.dll"
  Delete "$INSTDIR\icon.ico"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Blocker"
  DeleteRegKey HKLM "Software\Blocker"
SectionEnd
