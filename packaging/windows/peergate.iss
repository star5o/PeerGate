; PeerGate Windows One-Click Installer (Inno Setup 6)
; Bundles Desktop GUI + CLI + WHQL-signed Wintun driver, adds Start Menu / Desktop shortcuts,
; adds CLI to System PATH, and optionally installs & starts the PeerGate Windows background service.

#ifndef AppVersion
  #define AppVersion "0.2.3"
#endif
#ifndef StageDir
  #define StageDir "..\..\dist-desktop\win-stage"
#endif
#ifndef OutputDir
  #define OutputDir "..\..\dist-desktop"
#endif

[Setup]
AppId={{B4E7D1F2-8C3A-4E91-9A25-5F0D2C8E4B17}}
AppName=PeerGate
AppVersion={#AppVersion}
AppVerName=PeerGate {#AppVersion}
AppPublisher=PeerGate
AppPublisherURL=https://github.com/star5o/PeerGate
AppSupportURL=https://github.com/star5o/PeerGate/issues
DefaultDirName={autopf}\PeerGate
DefaultGroupName=PeerGate
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OutputDir}
OutputBaseFilename=PeerGate-Setup-x64
SetupIconFile=..\assets\peergate.ico
UninstallDisplayIcon={app}\peergate.ico
UninstallDisplayName=PeerGate
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ChangesEnvironment=yes
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional options:"
Name: "addtopath"; Description: "Add &peergate CLI to System PATH"; GroupDescription: "Additional options:"
Name: "installservice"; Description: "Install && start PeerGate Windows background &service (recommended — auto-start on boot, no UAC prompt on connect)"; GroupDescription: "Additional options:"

[Files]
Source: "{#StageDir}\peergate-desktop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\peergate.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\peergate.ico"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\PeerGate"; Filename: "{app}\peergate-desktop.exe"; IconFilename: "{app}\peergate.ico"
Name: "{group}\Uninstall PeerGate"; Filename: "{uninstallexe}"
Name: "{autodesktop}\PeerGate"; Filename: "{app}\peergate-desktop.exe"; IconFilename: "{app}\peergate.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\peergate.exe"; Parameters: "service install"; StatusMsg: "Registering PeerGate Windows background service..."; Flags: runhidden waituntilterminated; Tasks: installservice
Filename: "{app}\peergate.exe"; Parameters: "service install"; StatusMsg: "Restoring PeerGate Windows background service..."; Flags: runhidden waituntilterminated; Check: ShouldRestoreService
Filename: "{app}\peergate-desktop.exe"; Description: "Launch PeerGate"; Flags: nowait postinstall runasoriginaluser

[UninstallRun]
Filename: "taskkill.exe"; Parameters: "/F /IM peergate-desktop.exe"; Flags: runhidden waituntilterminated; RunOnceId: "StopPeerGateDesktop"
Filename: "{app}\peergate.exe"; Parameters: "service uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "UninstallPeerGateService"

[Code]
const
  EnvKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';

var
  ServiceExistedBeforeUpgrade: Boolean;

function ShouldRestoreService: Boolean;
begin
  Result := ServiceExistedBeforeUpgrade and (not WizardIsTaskSelected('installservice'));
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Result := '';
  ServiceExistedBeforeUpgrade := Exec(ExpandConstant('{sys}\sc.exe'), 'query PeerGate', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
  { Gracefully stop any running PeerGate desktop or service before upgrading binaries }
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM peergate-desktop.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop PeerGate', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(600);
end;

procedure AddDirToSystemPath(const Dir: String);
var
  OrigPath, UpperPath, UpperDir: String;
begin
  if not RegQueryStringValue(HKEY_LOCAL_MACHINE, EnvKey, 'Path', OrigPath) then
    OrigPath := '';
  UpperPath := ';' + Uppercase(OrigPath) + ';';
  UpperDir := ';' + Uppercase(Dir) + ';';
  if Pos(UpperDir, UpperPath) > 0 then
    Exit;
  if (Length(OrigPath) > 0) and (OrigPath[Length(OrigPath)] <> ';') then
    OrigPath := OrigPath + ';';
  RegWriteExpandStringValue(HKEY_LOCAL_MACHINE, EnvKey, 'Path', OrigPath + Dir);
end;

procedure RemoveDirFromSystemPath(const Dir: String);
var
  OrigPath, NewPath, Part: String;
  P: Integer;
begin
  if not RegQueryStringValue(HKEY_LOCAL_MACHINE, EnvKey, 'Path', OrigPath) then
    Exit;
  NewPath := '';
  while Length(OrigPath) > 0 do
  begin
    P := Pos(';', OrigPath);
    if P = 0 then
    begin
      Part := OrigPath;
      OrigPath := '';
    end
    else
    begin
      Part := Copy(OrigPath, 1, P - 1);
      Delete(OrigPath, 1, P);
    end;
    if (Part <> '') and (CompareText(Part, Dir) <> 0) then
    begin
      if NewPath <> '' then
        NewPath := NewPath + ';';
      NewPath := NewPath + Part;
    end;
  end;
  RegWriteExpandStringValue(HKEY_LOCAL_MACHINE, EnvKey, 'Path', NewPath);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addtopath') then
    AddDirToSystemPath(ExpandConstant('{app}'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    RemoveDirFromSystemPath(ExpandConstant('{app}'));
end;
