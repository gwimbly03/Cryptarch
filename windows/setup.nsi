Unicode true
!include "MUI2.nsh"
!include "x64.nsh"
!define AppKey "Software\Microsoft\Windows\CurrentVersion\Uninstall\Cryptarch"
!define AppDir "$PROGRAMFILES64\Cryptarch"
!define MUI_ICON "..\assets\cryptarch.ico"
!define MUI_UNICON "..\assets\cryptarch.ico"
Name "Cryptarch"
OutFile "..\dist\Cryptarch-Setup.exe"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "Cryptarch"
VIAddVersionKey "FileDescription" "Cryptarch Setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Cryptarch contributors"

!define MUI_WELCOMEPAGE_TEXT "This will install Cryptarch ${VERSION} for all users in ${AppDir}.$\r$\n$\r$\nBefore upgrading, choose Quit Cryptarch in Settings or quit from the system tray."
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_TEXT "Open Cryptarch from the Start menu. Your vault and settings are stored separately for each Windows user."
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_OK|MB_ICONSTOP "Cryptarch requires 64-bit Windows." /SD IDOK
    Abort
  ${EndIf}
  SetRegView 64
  SetShellVarContext all
  StrCpy $INSTDIR "${AppDir}"
FunctionEnd

Section "Cryptarch and Start menu shortcut" Main
  SectionIn RO
  SetOutPath "$INSTDIR"
  ; Stage the complete image before changing the running installation.
  ; Windows allows renaming a mapped executable, but not overwriting it.
  SetOverwrite on
  File /oname=Cryptarch.exe.new "..\dist\Cryptarch.exe"
  IfFileExists "$INSTDIR\Cryptarch.exe" 0 activate
  Delete "$INSTDIR\Cryptarch.exe.previous"
  ClearErrors
  Rename "$INSTDIR\Cryptarch.exe" "$INSTDIR\Cryptarch.exe.previous"
  IfErrors failed
  activate:
  ClearErrors
  Rename "$INSTDIR\Cryptarch.exe.new" "$INSTDIR\Cryptarch.exe"
  IfErrors 0 installed
  Rename "$INSTDIR\Cryptarch.exe.previous" "$INSTDIR\Cryptarch.exe"
  failed:
  Delete "$INSTDIR\Cryptarch.exe.new"
  MessageBox MB_OK|MB_ICONSTOP "Couldn't update Cryptarch. Quit the app and try again." /SD IDOK
  SetErrorLevel 2
  Abort
  installed:
  ; A running copy may keep this file in use until the next upgrade.
  Delete "$INSTDIR\Cryptarch.exe.previous"
  ClearErrors
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  CreateShortcut "$SMPROGRAMS\Cryptarch.lnk" "$INSTDIR\Cryptarch.exe"
  WriteRegStr HKLM "${AppKey}" "DisplayName" "Cryptarch"
  WriteRegStr HKLM "${AppKey}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${AppKey}" "Publisher" "Cryptarch"
  WriteRegStr HKLM "${AppKey}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${AppKey}" "DisplayIcon" "$INSTDIR\Cryptarch.exe"
  WriteRegStr HKLM "${AppKey}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKLM "${AppKey}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegDWORD HKLM "${AppKey}" "NoModify" 1
  WriteRegDWORD HKLM "${AppKey}" "NoRepair" 1
SectionEnd

Section /o "Desktop shortcut" Desktop
  CreateShortcut "$DESKTOP\Cryptarch.lnk" "$INSTDIR\Cryptarch.exe"
SectionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${Main} "Install Cryptarch for all users in ${AppDir}."
  !insertmacro MUI_DESCRIPTION_TEXT ${Desktop} "Add a shortcut to the public desktop."
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Section "Uninstall"
  SetRegView 64
  SetShellVarContext all
  StrCpy $INSTDIR "${AppDir}"
  ClearErrors
  Delete "$INSTDIR\Cryptarch.exe"
  IfErrors 0 removed
  MessageBox MB_OK|MB_ICONSTOP "Quit Cryptarch from the tray, then try again." /SD IDOK
  Abort
  removed:
  Delete "$INSTDIR\Cryptarch.exe.previous"
  Delete "$INSTDIR\Cryptarch.exe.new"
  Delete "$SMPROGRAMS\Cryptarch.lnk"
  Delete "$DESKTOP\Cryptarch.lnk"
  DeleteRegKey HKLM "${AppKey}"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
SectionEnd
