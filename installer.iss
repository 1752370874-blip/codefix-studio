; CodeFix Studio 安装包脚本（Inno Setup 6.5+）
;
; 编译：ISCC.exe /DAppVersion=1.0.0 installer.iss
;   或  python build.py --installer   （会先打包再自动调 ISCC）
;
; 几个刻意的选择：
; - PrivilegesRequired=lowest：按用户装到 %LOCALAPPDATA%\Programs，不弹 UAC。
;   这类开发工具没必要进 Program Files，装不装也不该惊动管理员。
; - 右键菜单写 HKCU 而不是 HKLM，同样是免提权；卸载时 uninsdeletekey 自动清掉。
; - 默认不勾选右键菜单，勾不勾由用户决定 —— 装个工具就往资源管理器里塞条目很讨厌。

#define AppName "CodeFix Studio"
#define AppShortName "CodeFix"
#define AppExe "CodeFix.exe"
#define AppPublisher "CodeFix"
#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif

[Setup]
; AppId 一旦发布就不能改，否则升级会被当成另一个软件重装一遍
AppId={{B7E1C9A2-4F3D-4A61-9C5E-2D8B7A6F0C13}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
VersionInfoVersion={#AppVersion}
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=dist
OutputBaseFilename=CodeFix-Setup-{#AppVersion}
SetupIconFile=assets\codefix.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
WizardStyle=modern
WizardImageFile=installer\wizard-large.png
WizardSmallImageFile=installer\wizard-small.png
Compression=lzma2/max
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; 覆盖安装前先把正在运行的窗口关掉，否则 exe 被占用写不进去
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "cn"; MessagesFile: "installer\ChineseSimplified.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
cn.ContextMenu=把「用 CodeFix 扫描」加入文件夹右键菜单
cn.ContextMenuDesc=不勾选也能用，只是资源管理器里不会出现这个条目。
cn.NeedBrowser=没有检测到 Edge 或 Chrome。%n%nCodeFix 的窗口是用浏览器「应用模式」打开的，缺了它启动后会是一片空白。%n%n可以先去装一个，或者继续安装（装完再补也行）。
en.ContextMenu=Add "Scan with CodeFix" to the folder context menu
en.ContextMenuDesc=Optional. Without it you just won't see the entry in Explorer.
en.NeedBrowser=Neither Edge nor Chrome was found.%n%nCodeFix opens its window using the browser's app mode; without one it will start blank.%n%nYou can install a browser first, or continue anyway.

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "contextmenu"; Description: "{cm:ContextMenu}"; GroupDescription: "{cm:ContextMenuDesc}"; Flags: unchecked

[Files]
Source: "dist\{#AppExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "assets\codefix.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"; IconFilename: "{app}\codefix.ico"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; IconFilename: "{app}\codefix.ico"; Tasks: desktopicon

[Registry]
; 文件夹右键 → 扫描这个目录
Root: HKCU; Subkey: "Software\Classes\Directory\shell\CodeFixScan"; ValueType: string; \
    ValueName: ""; ValueData: "用 CodeFix 扫描"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\CodeFixScan"; ValueType: string; \
    ValueName: "Icon"; ValueData: "{app}\codefix.ico"; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\CodeFixScan\command"; ValueType: string; \
    ValueName: ""; ValueData: """{app}\{#AppExe}"" --path ""%1"""; Tasks: contextmenu
; 目录空白处右键 → 扫描当前目录（%V 是当前目录，%1 在这种场景下是空的）
Root: HKCU; Subkey: "Software\Classes\Directory\Background\shell\CodeFixScan"; ValueType: string; \
    ValueName: ""; ValueData: "用 CodeFix 扫描"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\Background\shell\CodeFixScan"; ValueType: string; \
    ValueName: "Icon"; ValueData: "{app}\codefix.ico"; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\Background\shell\CodeFixScan\command"; ValueType: string; \
    ValueName: ""; ValueData: """{app}\{#AppExe}"" --path ""%V"""; Tasks: contextmenu

[Run]
Filename: "{app}\{#AppExe}"; Description: "{cm:LaunchProgram,{#StringChange(AppName, '&', '&&')}}"; \
    Flags: nowait postinstall skipifsilent

[Code]
function BrowserFound: Boolean;
var
  Names: array[0..3] of String;
  I: Integer;
begin
  Names[0] := ExpandConstant('{pf32}\Microsoft\Edge\Application\msedge.exe');
  Names[1] := ExpandConstant('{pf}\Microsoft\Edge\Application\msedge.exe');
  Names[2] := ExpandConstant('{pf32}\Google\Chrome\Application\chrome.exe');
  Names[3] := ExpandConstant('{pf}\Google\Chrome\Application\chrome.exe');
  Result := False;
  for I := 0 to 3 do
    if FileExists(Names[I]) then
      Result := True;
end;

function InitializeSetup: Boolean;
begin
  Result := True;
  // 只是提醒，不拦着装 —— 用户完全可能想先装工具、回头再补浏览器。
  // 静默安装时不弹窗：无人值守场景下弹框会卡住整个流程。
  if (not WizardSilent) and (not BrowserFound) then
    SuppressibleMsgBox(ExpandConstant('{cm:NeedBrowser}'), mbInformation, MB_OK, IDOK);
end;
