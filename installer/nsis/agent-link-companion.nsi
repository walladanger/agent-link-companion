; Per-user NSIS installer for Agent Link Companion.
; No admin rights. Logs, backups and config survive uninstall unless the
; user ticks the box on the uninstall page.
;
; Build (from this directory, after packaging/stage-payload.ps1):
;   makensis -DVERSION=0.1.0 -DPAYLOAD=..\..\dist\payload -DOUTFILE=..\..\dist\AgentLinkCompanion-0.1.0-unsigned-setup.exe agent-link-companion.nsi

Unicode True
ManifestDPIAware true

!include "MUI2.nsh"
!include "nsDialogs.nsh"
!include "LogicLib.nsh"

!ifndef VERSION
  !define VERSION "0.1.0"
!endif
!ifndef PAYLOAD
  !define PAYLOAD "..\..\dist\payload"
!endif
!ifndef OUTFILE
  !define OUTFILE "..\..\dist\AgentLinkCompanion-${VERSION}-unsigned-setup.exe"
!endif

Name "Agent Link Companion"
OutFile "${OUTFILE}"
InstallDir "$LOCALAPPDATA\Programs\Agent Link Companion"
InstallDirRegKey HKCU "Software\Agent Link Companion" "InstallDir"
RequestExecutionLevel user
ShowInstDetails show
ShowUninstDetails show

!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TITLE "Agent Link Companion"
!define MUI_WELCOMEPAGE_TEXT "This installs Agent Link Companion for the current Windows user only. It does not ask for administrator approval.$\r$\n$\r$\nLogs, backups and config are kept if you uninstall, unless you choose otherwise."

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
UninstPage custom un.DataChoice un.DataChoiceLeave
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Var RemoveDataDialog
Var RemoveDataCheckbox
Var RemoveData

Section "Install"
  SetOutPath "$INSTDIR"
  File /r "${PAYLOAD}\*.*"
  WriteUninstaller "$INSTDIR\uninstall.exe"

  WriteRegStr HKCU "Software\Agent Link Companion" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "Software\Agent Link Companion" "Version" "${VERSION}"

  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Agent Link Companion" "DisplayName" "Agent Link Companion"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Agent Link Companion" "UninstallString" "$\"$INSTDIR\uninstall.exe$\""
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Agent Link Companion" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Agent Link Companion" "Publisher" "Agent Link Companion contributors"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Agent Link Companion" "InstallLocation" "$INSTDIR"
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Agent Link Companion" "NoModify" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Agent Link Companion" "NoRepair" 1

  ; Start-menu shortcut and the login Run key exist only when the tray exe
  ; was staged. A payload of docs alone does not register a startup entry.
  IfFileExists "$INSTDIR\Agent Link Companion.exe" 0 no_tray
    CreateShortcut "$SMPROGRAMS\Agent Link Companion.lnk" "$INSTDIR\Agent Link Companion.exe"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Agent Link Companion" "$\"$INSTDIR\Agent Link Companion.exe$\""
  no_tray:
SectionEnd

Section "Uninstall"
  ; Program files only. User data is a separate choice below.
  RMDir /r "$INSTDIR"
  Delete "$SMPROGRAMS\Agent Link Companion.lnk"

  DeleteRegKey HKCU "Software\Agent Link Companion"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Agent Link Companion"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Agent Link Companion"

  ; User-level scheduled task. Failure is ignored: the task may never have
  ; been registered. Firewall removal needs an admin token; this per-user
  ; uninstaller tries and continues. WP-10's elevated helper is the reliable
  ; path for that rule. Not verified on a Windows VM from this branch.
  nsExec::ExecToLog 'schtasks /Delete /TN "Agent Link Hub" /F'
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="Agent Link"'

  ${If} $RemoveData == 1
    RMDir /r "$LOCALAPPDATA\AgentLink"
    RMDir /r "$APPDATA\AgentLink"
    RMDir /r "D:\DEBUGGING LOGS\Agent Link"
    RMDir /r "D:\DEBUGGING LOGS\_Backups and Restore Points\Config Backups\Agent Link"
  ${EndIf}
SectionEnd

Function un.DataChoice
  nsDialogs::Create 1018
  Pop $RemoveDataDialog
  ${If} $RemoveDataDialog == error
    Abort
  ${EndIf}
  ${NSD_CreateLabel} 0 0 100% 28u "Logs, backups and config are kept. Tick the box only if you want those deleted too. The D:\DEBUGGING LOGS folder itself is never removed."
  Pop $0
  ${NSD_CreateCheckbox} 0 36u 100% 12u "Also remove my logs, backups and config"
  Pop $RemoveDataCheckbox
  ${NSD_SetState} $RemoveDataCheckbox 0
  nsDialogs::Show
FunctionEnd

Function un.DataChoiceLeave
  ${NSD_GetState} $RemoveDataCheckbox $RemoveData
FunctionEnd
