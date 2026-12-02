; Tauri v2 NSIS installer hooks.
; The path is relative to apps/tray/src-tauri/tauri.conf.json:
;   ../../../installer/nsis/hooks.nsh
;
; Tauri's own template already installs per-user when
; bundle.windows.nsis.installMode is currentUser. These hooks only add the
; data-retention note. They do not delete logs, backups or config.

!macro NSIS_HOOK_PREINSTALL
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; The tray registers HKCU Run itself (WP-10). Do not add a second entry here.
!macroend

!macro NSIS_HOOK_PREUNINSTALL
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ; Intentionally empty. Uninstall keeps
  ;   %LOCALAPPDATA%\AgentLink
  ;   %APPDATA%\AgentLink
  ;   D:\DEBUGGING LOGS\Agent Link
  ;   D:\DEBUGGING LOGS\_Backups and Restore Points\Config Backups\Agent Link
  ; The standalone script installer/nsis/agent-link-companion.nsi asks before
  ; deleting those. Tauri's generated uninstaller does not.
!macroend
