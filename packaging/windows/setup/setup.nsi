; Invid Voice Server Setup: a wizard around install.ps1 (NSIS 3, built on
; Linux by packaging/build.ts with makensis).
;
; It asks where to install (a new install only) and how the server runs, then
; runs the package's install.ps1, which does all of the installing: checks,
; staging, the service or tray, firewall rules, rolling back on failure, and
; the entry in Installed apps that uninstalls it. An update keeps the folder
; and the mode it had; both can change later from the tray or the panel, or by
; uninstalling first.
;
; Defined by build.ts:
;   VERSION      1.1.0 (or 1.1.0-dev for a development build)
;   FILEVERSION  1.1.0.0 (Windows' four numbers)
;   PACKAGE_DIR  the unpacked Windows package (what the zip holds)
;   SETUP_DIR    this folder (bitmaps)
;   OUTFILE      where to write Setup.exe

Unicode true
ManifestDPIAware true
RequestExecutionLevel admin
SetCompressor /SOLID lzma
Name "Invid Voice Server"
OutFile "${OUTFILE}"
InstallDir "$PROGRAMFILES64\Invid Voice Server"
BrandingText "Invid Voice Server ${VERSION}"
ShowInstDetails show

VIProductVersion "${FILEVERSION}"
VIAddVersionKey "ProductName" "Invid Voice Server"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "FileDescription" "Invid Voice Server Setup"
VIAddVersionKey "CompanyName" "Invid"
VIAddVersionKey "LegalCopyright" "Invid"

!include "MUI2.nsh"
!include "nsDialogs.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"
!include "WinVer.nsh"

; 64-bit PowerShell from this 32-bit installer: System32 would be redirected.
!define POWERSHELL "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
; Where the panel is when the server does not say otherwise.
!define PANEL "http://127.0.0.1:9988"
!define REG_KEY "SOFTWARE\Invid\Voice Server"

Var Installed     ; the program folder of an install there is, or ""
Var Mode          ; Service or Tray
Var ServiceRadio
Var TrayRadio
Var SetupCode     ; the first-run code, for a new server
Var Failed        ; 1 when install.ps1 failed
Var FinishTitle
Var FinishText

!define MUI_ICON "${PACKAGE_DIR}\tray\server-running.ico"
!define MUI_HEADERIMAGE
!define MUI_HEADERIMAGE_BITMAP "${SETUP_DIR}\header.bmp"
!define MUI_WELCOMEFINISHPAGE_BITMAP "${SETUP_DIR}\sidebar.bmp"
!define MUI_ABORTWARNING

!define MUI_WELCOMEPAGE_TITLE "Invid Voice Server ${VERSION}"
!define MUI_WELCOMEPAGE_TEXT "Your own voice server for Invid Desktop: voice channels, encrypted text and screen sharing for the people you invite.$\r$\n$\r$\nSetup installs the server, starts it and adds a tray icon that shows whether it is running. You then finish setting it up in its web panel.$\r$\n$\r$\nClick Next to continue."
!insertmacro MUI_PAGE_WELCOME

!define MUI_PAGE_CUSTOMFUNCTION_PRE SkipWhenInstalled
!define MUI_PAGE_CUSTOMFUNCTION_LEAVE CheckFolder
!define MUI_DIRECTORYPAGE_TEXT_TOP "Setup installs Invid Voice Server in this folder. Its channels, history and settings are kept apart, in ProgramData\InvidVoice.$\r$\n$\r$\nThe server can run as a Windows service, so only administrators may change the folder. Outside Program Files, Setup makes it so, and keeps the program in a folder named program inside it."
!insertmacro MUI_PAGE_DIRECTORY

Page custom ModePage ModeLeave

!insertmacro MUI_PAGE_INSTFILES

!define MUI_FINISHPAGE_TITLE "$FinishTitle"
!define MUI_FINISHPAGE_TEXT "$FinishText"
!define MUI_FINISHPAGE_TEXT_LARGE
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "Open the web panel"
!define MUI_FINISHPAGE_RUN_FUNCTION OpenPanel
!define MUI_FINISHPAGE_SHOWREADME
!define MUI_FINISHPAGE_SHOWREADME_TEXT "Copy the setup code"
!define MUI_FINISHPAGE_SHOWREADME_FUNCTION CopyCode
!define MUI_FINISHPAGE_NOREBOOTSUPPORT
!define MUI_PAGE_CUSTOMFUNCTION_SHOW FinishShow
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_LANGUAGE "English"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "Invid Voice Server needs 64-bit Windows."
    Abort
  ${EndIf}
  ; Windows 10 1809 or Windows Server 2019 (build 17763), as install.ps1 expects.
  ${IfNot} ${AtLeastBuild} 17763
    MessageBox MB_ICONSTOP "Invid Voice Server needs Windows 10 version 1809, Windows Server 2019 or later."
    Abort
  ${EndIf}
  UserInfo::GetAccountType
  Pop $0
  ${If} $0 != "Admin"
    MessageBox MB_ICONSTOP "Setup needs administrator rights. Run it again and allow it to make changes."
    Abort
  ${EndIf}
  SetRegView 64
  StrCpy $Mode "Service"

  ; An install there is: its folder, else the one from before folders could be chosen.
  ReadRegStr $Installed HKLM "${REG_KEY}" "InstallDir"
  ; The native program, or 1.0.0's Node runtime.
  ${If} $Installed != ""
  ${AndIfNot} ${FileExists} "$Installed\invid-voice.exe"
  ${AndIfNot} ${FileExists} "$Installed\node.exe"
    StrCpy $Installed ""
  ${EndIf}
  ${If} $Installed == ""
  ${AndIf} ${FileExists} "$PROGRAMFILES64\Invid Voice Server\invid-voice.exe"
    StrCpy $Installed "$PROGRAMFILES64\Invid Voice Server"
  ${EndIf}
  ${If} $Installed == ""
  ${AndIf} ${FileExists} "$PROGRAMFILES64\Invid Voice Server\node.exe"
    StrCpy $Installed "$PROGRAMFILES64\Invid Voice Server"
  ${EndIf}
  ${If} $Installed != ""
    StrCpy $INSTDIR $Installed
  ${EndIf}

  ; The folder check runs before anything is copied.
  InitPluginsDir
  File "/oname=$PLUGINSDIR\folder.ps1" "${PACKAGE_DIR}\folder.ps1"
FunctionEnd

Function SkipWhenInstalled
  ${If} $Installed != ""
    Abort
  ${EndIf}
FunctionEnd

; folder.ps1 -Check prints "ok", or why the folder can't hold the server.
Function CheckFolder
  nsExec::ExecToStack '"${POWERSHELL}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\folder.ps1" -Check "$INSTDIR"'
  Pop $0
  Pop $1
  ${If} $0 != 0
    ${If} $0 == "error"
      StrCpy $1 "Windows PowerShell could not be started to check the folder."
    ${EndIf}
    MessageBox MB_ICONEXCLAMATION "This folder can't hold Invid Voice Server:$\r$\n$\r$\n$1"
    Abort
  ${EndIf}
FunctionEnd

Function ModePage
  ; An update keeps its mode: the tray and the panel switch it.
  ${If} $Installed != ""
    Abort
  ${EndIf}
  !insertmacro MUI_HEADER_TEXT "How should the server run?" "You can switch later in the web panel's Settings or from the tray icon."
  nsDialogs::Create 1018
  Pop $0
  ${If} $0 == error
    Abort
  ${EndIf}
  ${NSD_CreateRadioButton} 0 0 100% 12u "As a Windows service (recommended)"
  Pop $ServiceRadio
  ${NSD_CreateLabel} 12u 14u -12u 20u "Runs whether or not anyone is signed in. For a computer that serves around the clock."
  Pop $0
  ${NSD_CreateRadioButton} 0 42u 100% 12u "From the tray icon, as you"
  Pop $TrayRadio
  ${NSD_CreateLabel} 12u 56u -12u 28u "Runs only while you are signed in: signing out, or quitting the tray, stops it. For a PC you sit at."
  Pop $0
  ${NSD_CreateLabel} 0 96u 100% 24u "Either way a tray icon shows whether the server is running, and starts, stops and restarts it."
  Pop $0
  ${If} $Mode == "Tray"
    ${NSD_Check} $TrayRadio
  ${Else}
    ${NSD_Check} $ServiceRadio
  ${EndIf}
  nsDialogs::Show
FunctionEnd

Function ModeLeave
  ${NSD_GetState} $TrayRadio $0
  ${If} $0 == ${BST_CHECKED}
    StrCpy $Mode "Tray"
  ${Else}
    StrCpy $Mode "Service"
  ${EndIf}
FunctionEnd

; Drops a trailing line break from $0.
Function TrimLine
  ${Do}
    StrCpy $1 $0 1 -1
    ${If} $1 == "$\r"
    ${OrIf} $1 == "$\n"
      StrCpy $0 $0 -1
    ${Else}
      ${Break}
    ${EndIf}
  ${Loop}
FunctionEnd

Section "Invid Voice Server"
  StrCpy $Failed 0
  DetailPrint "Unpacking Invid Voice Server ${VERSION}…"
  SetOutPath "$PLUGINSDIR\package"
  File /r "${PACKAGE_DIR}\*"
  ; Nothing of Setup's own stays in the package folder while install.ps1 runs.
  SetOutPath "$PLUGINSDIR"

  ${If} $Installed == ""
    StrCpy $2 ' -Mode $Mode -InstallDir "$INSTDIR"'
  ${Else}
    StrCpy $2 ""
  ${EndIf}
  DetailPrint "Installing…"
  nsExec::ExecToLog '"${POWERSHELL}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\package\install.ps1"$2'
  Pop $0
  ${If} $0 != 0
    StrCpy $Failed 1
    ; Silent callers must be able to distinguish a failed upgrade.
    SetErrorLevel 1
    DetailPrint "Setup failed (exit code $0). The lines above say why."
    StrCpy $FinishTitle "Invid Voice Server wasn't installed"
    StrCpy $FinishText "Setup stopped. The details on the previous page say what happened and what is running now.$\r$\n$\r$\nThe server's logs are in ProgramData\InvidVoice\logs."
    ; Not Abort: that would stop on this page, and the finish page says what happened.
    Return
  ${EndIf}

  StrCpy $FinishTitle "Invid Voice Server is running"
  ${If} $Installed != ""
    StrCpy $FinishText "Invid Voice Server is updated to ${VERSION}. Its settings, channels and history are as they were."
    Return
  ${EndIf}

  ; A new install: the code that finishes setting it up in the panel.
  ReadRegStr $3 HKLM "${REG_KEY}" "InstallDir"
  nsExec::ExecToStack '"$3\invid-voice.exe" setup-code'
  Pop $1
  Pop $0
  Call TrimLine
  ${If} $1 != 0
  ${OrIf} $0 == ""
    StrCpy $FinishText "Open the web panel on this computer. Your setup code is in the details on the previous page; you can also print it with: invid-voice setup-code"
  ${ElseIf} $0 == "This server is already set up."
    StrCpy $FinishText "This computer's server data was kept, so it is already set up. Sign in to the web panel with your panel password."
  ${Else}
    StrCpy $SetupCode $0
    StrCpy $FinishText "Your setup code:$\r$\n$\r$\n        $SetupCode$\r$\n$\r$\nOpen the web panel on this computer, enter the code and choose a panel password. The panel then shows the address to give people.$\r$\n$\r$\nOpen 9987 TCP and UDP on your router or cloud firewall too: Windows Firewall already allows them."
  ${EndIf}
SectionEnd

Function FinishShow
  ; Nothing to open or copy after a failure; nothing to copy without a code.
  ${If} $Failed == 1
    ShowWindow $mui.FinishPage.Run ${SW_HIDE}
    ${NSD_Uncheck} $mui.FinishPage.Run
  ${EndIf}
  ${If} $SetupCode == ""
    ShowWindow $mui.FinishPage.ShowReadme ${SW_HIDE}
  ${EndIf}
  ${NSD_Uncheck} $mui.FinishPage.ShowReadme
FunctionEnd

Function OpenPanel
  ; An update keeps a panel that was moved. panel-url prints nothing but an
  ; http(s) address; anything else is an error.
  ReadRegStr $3 HKLM "${REG_KEY}" "InstallDir"
  nsExec::ExecToStack '"$3\invid-voice.exe" panel-url'
  Pop $1
  Pop $0
  Call TrimLine
  StrCpy $2 $0 4
  ${If} $1 != 0
  ${OrIf} $2 != "http"
    StrCpy $0 "${PANEL}"
  ${EndIf}
  ExecShell "open" "$0"
FunctionEnd

Function CopyCode
  ${If} $SetupCode != ""
    nsExec::Exec '"${POWERSHELL}" -NoProfile -NonInteractive -Command "Set-Clipboard -Value $\'$SetupCode$\'"'
    Pop $0
  ${EndIf}
FunctionEnd
