; ==============================================================================
; سكربت إنشاء مُثبّت NetFlow Pro v3.0.0 الرسمي لنظام Windows (وضع --onedir)
; ==============================================================================

#define MyAppName "NetFlow Pro"
#define MyAppVersion "3.0.0"
#define MyAppPublisher "NetFlow Pro Studio"
#define MyAppURL "https://netflow-pro.vercel.app"
#define MyAppExeName "NetFlowPro.exe"

[Setup]
AppId={{8F4E9A12-3B7D-4C21-9E5A-1029384756AB}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
; طلب صلاحيات المسؤول تلقائياً عند التثبيت لتشغيل محرك WinDivert بدون تعارض
PrivilegesRequired=admin
; مجلد واسم ملف التثبيت النهائي المطابق حرفياً لروابط التحميل في الموقع
OutputDir=C:\NetFlowBuild\Installer
OutputBaseFilename=NetFlowPro_Setup_Win64
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
; إغلاق أي نسخة قديمة تعمل قبل التحديث أو إعادة التثبيت لمنع تعارض الملفات
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
; جعل خيار التشغيل التلقائي غير محدد افتراضياً (unchecked) حتى لا يعمل في الخلفية دون رغبة المستخدم
Name: "startupicon"; Description: "تشغيل NetFlow Pro v3.0.0 تلقائياً مع بدء تشغيل الويندوز"; GroupDescription: "خيارات التشغيل:"; Flags: unchecked

[Files]
Source: "C:\NetFlowBuild\dist\NetFlowPro\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "D:\NetLimiter_Pro\README.md"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "D:\NetLimiter_Pro\دليل_استخدام.md"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "D:\NetLimiter_Pro\net_rules.json"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"
Name: "{group}\دليل الاستخدام"; Filename: "{app}\دليل_استخدام.md"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Tasks: desktopicon

[Registry]
; تشغيل البرنامج بواجهة ظاهرة (بدون --minimized) فقط إذا اختار المستخدم تفعيله مع الويندوز
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "NetFlowPro"; ValueData: """{app}\{#MyAppExeName}"""; Flags: uninsdeletevalue; Tasks: startupicon

[Run]
; تشغيل البرنامج بعد التثبيت بصلاحيات المسؤول وبشكل طبيعي (ليس في الخلفية) بدون إظهار CMD
Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent