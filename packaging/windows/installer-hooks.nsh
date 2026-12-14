!macro NSIS_HOOK_POSTINSTALL
  ExecWait '"$INSTDIR\blocker-daemon.exe" install --yes --random-password'
  WriteRegStr HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Run" "BlockerGUI" '"$INSTDIR\blocker-gui.exe"'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ExecWait '"$INSTDIR\blocker-daemon.exe" uninstall'
  DeleteRegValue HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Run" "BlockerGUI"
!macroend
