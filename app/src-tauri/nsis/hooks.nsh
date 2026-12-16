!macro NSIS_HOOK_POSTINSTALL
  nsExec::ExecToLog '"$INSTDIR\bin\wtw.exe" install --silent'
  Pop $0
  SetShellVarContext current
  CreateShortCut "$SMPROGRAMS\Win-Tripwire.lnk" "$INSTDIR\Win-Tripwire.exe" "" "$INSTDIR\Win-Tripwire.exe" 0
  CreateShortCut "$SMPROGRAMS\WTW.lnk" "$INSTDIR\Win-Tripwire.exe" "" "$INSTDIR\Win-Tripwire.exe" 0
  Exec '"$INSTDIR\Win-Tripwire.exe" --first-run'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::ExecToLog 'cmd.exe /C taskkill /F /IM Win-Tripwire.exe /T >nul 2>&1 || exit 0'
  Pop $0
  nsExec::ExecToLog '"$INSTDIR\bin\wtw.exe" uninstall --silent'
  Pop $0
!macroend
