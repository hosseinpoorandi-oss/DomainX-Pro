; Optional per-user installer. The standalone EXE does not require it.
[Setup]
AppName=DomainX Pro
AppVersion=1.0.0
AppPublisher=Hossein
DefaultDirName={localappdata}\DomainX Pro
DefaultGroupName=DomainX Pro
PrivilegesRequired=lowest
OutputDir=Output
OutputBaseFilename=DomainX-Pro-Setup
Compression=lzma
SolidCompression=yes
SetupIconFile=..\assets\icons\app.ico
UninstallDisplayIcon={app}\DomainX-Pro.exe

[Files]
Source: "..\dist\DomainX-Pro.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\DomainX Pro"; Filename: "{app}\DomainX-Pro.exe"
Name: "{autodesktop}\DomainX Pro"; Filename: "{app}\DomainX-Pro.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Run]
Filename: "{app}\DomainX-Pro.exe"; Description: "Launch DomainX Pro"; Flags: nowait postinstall skipifsilent
