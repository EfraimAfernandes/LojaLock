; Script Inno Setup para gerar o instalador LojaLock_Setup.exe
; Como usar:
;   1. Compile primeiro o LojaLock.exe usando compilar_lojalock.bat
;   2. Instale o Inno Setup (https://jrsoftware.org/isinfo.php)
;   3. Abra este arquivo no Inno Setup e clique em "Compile" (Ctrl+F9)

#define MyAppName "LojaLock"
#define MyAppVersion "1.1.1"
#define MyAppPublisher "LojaLock"
#define MyAppExeName "LojaLock.exe"

[Setup]
AppId={{8D4F6C2B-3A91-4E5B-9C12-7E2F0A1B4D90}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
PrivilegesRequired=admin
OutputDir=installer_output
OutputBaseFilename=LojaLock_Setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesInstallIn64BitMode=x64compatible
SetupIconFile=assets\lojalock.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
CloseApplications=yes

[Languages]
Name: "brazilianportuguese"; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl"

[Tasks]
Name: "desktopicon"; Description: "Criar atalho na Área de Trabalho"; GroupDescription: "Atalhos adicionais:"
Name: "autostart"; Description: "Iniciar automaticamente com o Windows (minimizado na bandeja)"; GroupDescription: "Inicialização:"

[Files]
Source: "dist\LojaLock\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Desinstalar {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "schtasks.exe"; Parameters: "/Create /TN ""LojaLock_AutoStart"" /TR ""\""{app}\{#MyAppExeName}\"" --minimized"" /SC ONLOGON /RL HIGHEST /F"; Flags: runhidden; Tasks: autostart
Filename: "{app}\{#MyAppExeName}"; Description: "Abrir {#MyAppName} agora"; Flags: nowait postinstall skipifsilent shellexec

[UninstallRun]
Filename: "schtasks.exe"; Parameters: "/Delete /TN ""LojaLock_AutoStart"" /F"; Flags: runhidden; RunOnceId: "RemoveLojaLockAutoStart"
