!include "StrFunc.nsh"
${StrStr}

!macro CloseInstalledUiOnly
  ; Safely close ONLY interactive (SessionId != 0) UI processes whose exact
  ; ExecutablePath matches "$INSTDIR\Win-TripWire.exe". Never uses image-wide
  ; taskkill /IM, so Session 0 service, portable copies, and CLI calls are untouched.
  nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "$target = [System.IO.Path]::GetFullPath(\"$INSTDIR\Win-TripWire.exe\"); $procs = @(Get-CimInstance Win32_Process | Where-Object { $_.Name -ieq ''Win-TripWire.exe'' -and $_.ExecutablePath -and ([System.IO.Path]::GetFullPath($_.ExecutablePath) -ieq $target) -and ($_.SessionId -ne 0) -and ($_.ProcessId -ne $PID) }); foreach ($p in $procs) { $gp = Get-Process -Id $p.ProcessId -ErrorAction SilentlyContinue; if ($gp) { $null = $gp.CloseMainWindow() } }; Start-Sleep -Milliseconds 1500; foreach ($p in $procs) { $still = Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -eq $p.ProcessId } | Select-Object -First 1; if ($still -and $still.ExecutablePath -and ([System.IO.Path]::GetFullPath($still.ExecutablePath) -ieq $target) -and ($still.CreationDate -eq $p.CreationDate) -and ($still.SessionId -ne 0)) { Stop-Process -Id $still.ProcessId -Force -ErrorAction SilentlyContinue } }"'
  Pop $0
!macroend

!macro NSIS_HOOK_PREINSTALL
  SetOutPath "$INSTDIR"
  ; Clean stop via SCM so the service executes its Fix-2 CleanStop owned-containment release.
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop WinTripwire'
  Pop $0
  StrCpy $1 0
  stop_wait_loop:
    IntOp $1 $1 + 1
    IntCmp $1 15 stop_wait_timeout stop_wait_continue stop_wait_continue
    stop_wait_continue:
    Sleep 500
    nsExec::ExecToStack '"$SYSDIR\sc.exe" query WinTripwire'
    Pop $2
    Pop $3
    StrCmp $2 "0" stop_wait_check_state stop_wait_done
    stop_wait_check_state:
      ${StrStr} $4 $3 "STOPPED"
      StrCmp $4 "" stop_wait_loop stop_wait_done
  stop_wait_timeout:
    DetailPrint "ERROR: WinTripwire service did not reach STOPPED before upgrade/reinstall. Aborting without force-killing by image name."
    Abort "WinTripwire service failed to stop cleanly. Stop the service and retry installation."
  stop_wait_done:
  !insertmacro CloseInstalledUiOnly
!macroend

Function RunMainBinaryFirstRun
  nsis_tauri_utils::RunAsUser "$INSTDIR\Win-TripWire.exe" "--first-run"
FunctionEnd

!macro NSIS_HOOK_PREFINISHPAGE
  !undef MUI_FINISHPAGE_RUN_FUNCTION
  !define MUI_FINISHPAGE_RUN_FUNCTION RunMainBinaryFirstRun
!macroend

!macro NSIS_HOOK_POSTINSTALL
  SetOutPath "$INSTDIR"
  IfFileExists "$INSTDIR\Win-TripWire.exe" +2 0
    DetailPrint "ERROR: Missing installed executable $INSTDIR\Win-TripWire.exe"

  nsExec::ExecToLog '"$INSTDIR\Win-TripWire.exe" install --silent'
  Pop $0
  StrCmp $0 "0" wtw_ok 0
    DetailPrint "WARNING: Win-TripWire install exited with code $0 — attempting direct service start"
    nsExec::ExecToLog '"$SYSDIR\sc.exe" start WinTripwire'
    Pop $1
    DetailPrint "sc start WinTripwire exited with code $1"
  wtw_ok:

  StrCpy $2 0
  svc_verify_loop:
    nsExec::ExecToStack '"$SYSDIR\sc.exe" query WinTripwire'
    Pop $3
    Pop $4
    StrCmp $3 "0" svc_verify_parse svc_verify_retry
    svc_verify_parse:
      ${StrStr} $5 $4 "RUNNING"
      StrCmp $5 "" svc_verify_not_running svc_verify_running
    svc_verify_running:
      DetailPrint "WinTripwire service is RUNNING."
      Goto svc_verify_done
    svc_verify_not_running:
      DetailPrint "WinTripwire service present but not yet RUNNING; retrying."
    svc_verify_retry:
      IntOp $2 $2 + 1
      IntCmp $2 8 svc_verify_fail svc_verify_sleep svc_verify_sleep
    svc_verify_sleep:
      Sleep 1000
      Goto svc_verify_loop
  svc_verify_fail:
    DetailPrint "WARNING: WinTripwire service did not reach RUNNING within bounded timeout."
  svc_verify_done:

  SetShellVarContext all
  CreateShortCut "$SMPROGRAMS\Win-Tripwire.lnk" "$INSTDIR\Win-TripWire.exe" "" "$INSTDIR\Win-TripWire.exe" 0
  CreateShortCut "$SMPROGRAMS\WTW.lnk" "$INSTDIR\Win-TripWire.exe" "" "$INSTDIR\Win-TripWire.exe" 0
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  SetOutPath "$INSTDIR"
  ; Run unified uninstall FIRST: stops service via SCM, verifies/releases owned containment
  ; with full PID+CreateTime identity checks, and aborts if unresolved containment remains.
  nsExec::ExecToLog '"$INSTDIR\Win-TripWire.exe" uninstall --silent'
  Pop $0
  StrCmp $0 "0" uninstall_ok 0
    DetailPrint "ERROR: Win-TripWire uninstall exited with code $0; aborting removal to preserve containment recovery path."
    Abort "Uninstall failed while stopping service or releasing owned containment (exit code $0)."
  uninstall_ok:
  !insertmacro CloseInstalledUiOnly
  SetShellVarContext all
  Delete "$SMPROGRAMS\Win-Tripwire.lnk"
  Delete "$SMPROGRAMS\WTW.lnk"
!macroend
