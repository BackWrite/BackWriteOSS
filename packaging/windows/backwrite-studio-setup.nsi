; SPDX-License-Identifier: Apache-2.0
; Backwrite Studio — Modern Windows Setup Installer (NSIS Modern UI 2)

Unicode true
SetCompressor /SOLID lzma

!include "MUI2.nsh"
!include "FileFunc.nsh"
!include "LogicLib.nsh"

!ifndef PRODUCT_VERSION
  !define PRODUCT_VERSION "0.1.0"
!endif

!define PRODUCT_NAME "Backwrite Studio"
!define PRODUCT_PUBLISHER "Backwrite"
!define PRODUCT_WEB_SITE "https://backwrite.dev"
!define PRODUCT_UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\BackwriteStudio"

Name "${PRODUCT_NAME} ${PRODUCT_VERSION}"
OutFile "..\..\dist\Backwrite-Studio-Setup-windows-x86_64.exe"
InstallDir "$LOCALAPPDATA\Programs\Backwrite Studio"
InstallDirRegKey HKCU "${PRODUCT_UNINST_KEY}" "InstallLocation"
RequestExecutionLevel user
BrandingText "Backwrite OSS · Zero-Docker Agent-Safe Databases"

; Modern UI 2 configuration
!define MUI_ABORTWARNING
!define MUI_ICON "..\..\desktop\assets\backwrite.ico"
!define MUI_UNICON "..\..\desktop\assets\backwrite.ico"

!define MUI_WELCOMEPAGE_TITLE "Welcome to Backwrite Studio Setup"
!define MUI_WELCOMEPAGE_TEXT "This wizard will install Backwrite Studio ${PRODUCT_VERSION}, the local Backwrite CLI (bw.exe), and initialize your local ~/.backwrite workspace.$\r$\n$\r$\n• Zero Docker required$\r$\n• 8 database engines with Copy-on-Write branching$\r$\n• Wire-level AST guardrails, PII masking & 58 MCP tools$\r$\n$\r$\nClick Next to continue."

!define MUI_FINISHPAGE_TITLE "Backwrite Studio is Ready"
!define MUI_FINISHPAGE_TEXT "Backwrite Studio and the 'bw' CLI have been installed on your computer.$\r$\n$\r$\nYour local data directory is initialized at %USERPROFILE%\.backwrite."
!define MUI_FINISHPAGE_RUN "$INSTDIR\Backwrite Studio.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Launch Backwrite Studio now"
!define MUI_FINISHPAGE_LINK "Visit backwrite.dev documentation"
!define MUI_FINISHPAGE_LINK_LOCATION "https://backwrite.dev/docs"

; Installer Pages
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "..\..\LICENSE"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

; Uninstaller Pages
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Section "Backwrite Studio & CLI" SecMain
  SectionIn RO

  ; Stop any running Backwrite Studio / bw daemon cleanly before upgrading files
  nsExec::ExecToLog 'taskkill /F /IM "Backwrite Studio.exe"'
  nsExec::ExecToLog 'taskkill /F /IM "bw.exe"'

  SetOutPath "$INSTDIR"
  File "/oname=Backwrite Studio.exe" "..\..\win-stage\Backwrite-Studio.exe"
  File "..\..\win-stage\bw.exe"
  File "..\..\LICENSE"
  File "..\..\desktop\assets\backwrite.ico"

  ; Initialize %USERPROFILE%\.backwrite workspace folders
  CreateDirectory "$PROFILE\.backwrite"
  CreateDirectory "$PROFILE\.backwrite\engines"
  CreateDirectory "$PROFILE\.backwrite\instances"
  CreateDirectory "$PROFILE\.backwrite\branches"
  CreateDirectory "$PROFILE\.backwrite\backups"
  CreateDirectory "$PROFILE\.backwrite\logs"

  ; Start Menu & Desktop Shortcuts
  CreateDirectory "$SMPROGRAMS\Backwrite Studio"
  CreateShortcut "$SMPROGRAMS\Backwrite Studio\Backwrite Studio.lnk" "$INSTDIR\Backwrite Studio.exe" "" "$INSTDIR\backwrite.ico" 0
  CreateShortcut "$SMPROGRAMS\Backwrite Studio\Uninstall Backwrite Studio.lnk" "$INSTDIR\Uninstall Backwrite Studio.exe" "" "$INSTDIR\backwrite.ico" 0
  CreateShortcut "$DESKTOP\Backwrite Studio.lnk" "$INSTDIR\Backwrite Studio.exe" "" "$INSTDIR\backwrite.ico" 0

  ; Add install dir to user PATH if not already present
  ReadRegStr $0 HKCU "Environment" "Path"
  ${If} $0 == ""
    WriteRegExpandStr HKCU "Environment" "Path" "$INSTDIR"
  ${Else}
    Push $0
    Push "$INSTDIR"
    Call StrContains
    Pop $1
    ${If} $1 == ""
      WriteRegExpandStr HKCU "Environment" "Path" "$0;$INSTDIR"
    ${EndIf}
  ${EndIf}
  SendMessage ${HWND_BROADCAST} ${WM_WININICHANGE} 0 "STR:Environment" /TIMEOUT=3000

  ; Write Uninstaller & Add/Remove Programs metadata
  WriteUninstaller "$INSTDIR\Uninstall Backwrite Studio.exe"
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0

  WriteRegStr HKCU "${PRODUCT_UNINST_KEY}" "DisplayName" "${PRODUCT_NAME}"
  WriteRegStr HKCU "${PRODUCT_UNINST_KEY}" "DisplayVersion" "${PRODUCT_VERSION}"
  WriteRegStr HKCU "${PRODUCT_UNINST_KEY}" "Publisher" "${PRODUCT_PUBLISHER}"
  WriteRegStr HKCU "${PRODUCT_UNINST_KEY}" "URLInfoAbout" "${PRODUCT_WEB_SITE}"
  WriteRegStr HKCU "${PRODUCT_UNINST_KEY}" "DisplayIcon" "$INSTDIR\backwrite.ico"
  WriteRegStr HKCU "${PRODUCT_UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${PRODUCT_UNINST_KEY}" "UninstallString" '"$INSTDIR\Uninstall Backwrite Studio.exe"'
  WriteRegDWORD HKCU "${PRODUCT_UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${PRODUCT_UNINST_KEY}" "NoRepair" 1
  WriteRegDWORD HKCU "${PRODUCT_UNINST_KEY}" "EstimatedSize" "$0"
SectionEnd

Section "Uninstall"
  nsExec::ExecToLog 'taskkill /F /IM "Backwrite Studio.exe"'
  nsExec::ExecToLog 'taskkill /F /IM "bw.exe"'

  Delete "$DESKTOP\Backwrite Studio.lnk"
  Delete "$SMPROGRAMS\Backwrite Studio\Backwrite Studio.lnk"
  Delete "$SMPROGRAMS\Backwrite Studio\Uninstall Backwrite Studio.lnk"
  RMDir "$SMPROGRAMS\Backwrite Studio"

  Delete "$INSTDIR\Backwrite Studio.exe"
  Delete "$INSTDIR\bw.exe"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\backwrite.ico"
  Delete "$INSTDIR\Uninstall Backwrite Studio.exe"
  RMDir "$INSTDIR"

  DeleteRegKey HKCU "${PRODUCT_UNINST_KEY}"
SectionEnd

; Helper: check if substring (top of stack) exists in string (second on stack)
Function StrContains
  Exch $R1 ; needle
  Exch 1
  Exch $R2 ; haystack
  Push $R3
  Push $R4
  Push $R5
  StrLen $R3 $R1
  StrCpy $R4 0
  loop:
    StrCpy $R5 $R2 $R3 $R4
    StrCmp $R5 $R1 found
    StrCmp $R5 "" notfound
    IntOp $R4 $R4 + 1
    Goto loop
  found:
    StrCpy $R1 "1"
    Goto done
  notfound:
    StrCpy $R1 ""
  done:
    Pop $R5
    Pop $R4
    Pop $R3
    Pop $R2
    Exch $R1
FunctionEnd
