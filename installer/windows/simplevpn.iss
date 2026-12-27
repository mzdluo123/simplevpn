; Built by scripts\build-windows.ps1, which stages the files and passes the version.

#ifndef AppVersion
  #error Pass /DAppVersion=x.y.z
#endif
#ifndef StageDir
  #define StageDir "..\..\dist\windows\stage"
#endif

#define AppExe "SimpleVPN.exe"
#define ServiceExe "tunnel-service.exe"

[Setup]
AppId={{B1D0A6C4-3E0F-4C5D-9B0E-5C1B7E0A9F42}
AppName=SimpleVPN
AppVersion={#AppVersion}
AppPublisher=rainchan
VersionInfoVersion={#AppVersion}
DefaultDirName={autopf}\SimpleVPN
; The service runs as SYSTEM, so its directory must not be writable for users.
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
; The driver has to match the processor, so emulation on ARM is not enough.
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
MinVersion=10.0.17763
CloseApplications=yes
RestartApplications=no
UninstallDisplayIcon={app}\{#AppExe}
OutputDir=..\..\dist\windows
OutputBaseFilename=SimpleVPN-{#AppVersion}-setup
SetupIconFile=..\..\app\windows\runner\resources\app_icon.ico
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
#ifdef Sign
SignTool=signtool
SignedUninstaller=yes
#endif

[InstallDelete]
; Assets of an older version.
Type: filesandordirs; Name: "{app}\data"

[Files]
Source: "{#StageDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\SimpleVPN"; Filename: "{app}\{#AppExe}"

[Run]
Filename: "{app}\{#AppExe}"; Description: "{cm:LaunchProgram,SimpleVPN}"; Flags: postinstall nowait skipifsilent runasoriginaluser

[UninstallRun]
; Runs before any file is removed.
Filename: "{app}\{#ServiceExe}"; Parameters: "uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveService"

[UninstallDelete]
Type: filesandordirs; Name: "{commonappdata}\SimpleVPN"

[Code]
function RunService(const Command: String): Boolean;
var
  ExitCode: Integer;
begin
  Result := Exec(ExpandConstant('{app}\{#ServiceExe}'), Command, '', SW_HIDE, ewWaitUntilTerminated, ExitCode)
    and (ExitCode = 0);
end;

{ On an upgrade, the service of the installed version keeps its files open. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if FileExists(ExpandConstant('{app}\{#ServiceExe}')) and not RunService('stop') then
    Result := 'The SimpleVPN service could not be stopped. Restart the computer and try again.';
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and not RunService('install') then
    SuppressibleMsgBox('The SimpleVPN service could not be started. Restart the computer; if that does not help, install SimpleVPN again.',
      mbError, MB_OK, IDOK);
end;

{ The mutex is held by the app while its window is open. }
function InitializeUninstall(): Boolean;
begin
  Result := True;
  while Result and CheckForMutexes('SimpleVPN.App') do
    Result := SuppressibleMsgBox('Close SimpleVPN to continue.', mbError, MB_OKCANCEL, IDCANCEL) = IDOK;
end;
