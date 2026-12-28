; Installer of the qhagent agent for Windows (Inno Setup 6.4 or later).
;   iscc /DAppVersion=0.1.0 /DStage=C:\path\stage packaging\windows\qhagent.iss
; Stage holds x64\ and x86\, each with qhagent.exe and plugins\ (programs and signed manifests).
; The setup is the same for everyone and holds no secret: address of the server, CA and keys come
; with the activation code.
;
; Unattended:  qhagent-setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CODEFILE="C:\code.txt" [/PROXY=http://proxy:3128]
;   Without /CODEFILE it updates a computer that is already configured. Exit code 0 = done, 10 = the
;   programs are installed but activation or service failed (see /LOG="file").
;
; Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef Stage
  #define Stage "..\..\dist\stage"
#endif

[Setup]
AppId={{8F0B4C52-6C1E-4E5B-9B57-3C5A5D0E7A11}
AppName=qhagent
AppVersion={#AppVersion}
AppVerName=qhagent {#AppVersion}
AppPublisher=Mariano Mancini (Qhawaq)
AppPublisherURL=https://github.com/Qhawaq/qhagent
AppSupportURL=https://github.com/Qhawaq/qhagent
VersionInfoVersion={#AppVersion}
VersionInfoProductName=qhagent
VersionInfoProductTextVersion={#AppVersion}
VersionInfoCompany=Mariano Mancini (Qhawaq)
VersionInfoDescription=qhagent setup
VersionInfoCopyright=Mariano Mancini (Qhawaq) and contributors. Apache License 2.0
DefaultDirName={autopf}\qhagent
; the service runs as SYSTEM from here: a directory users can write would be refused
DisableDirPage=yes
UsePreviousAppDir=no
DisableProgramGroupPage=yes
DisableReadyPage=no
PrivilegesRequired=admin
MinVersion=10.0
ArchitecturesInstallIn64BitMode=x64compatible
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
SetupLogging=yes
CloseApplications=no
ShowLanguageDialog=auto
UninstallDisplayName=qhagent
UninstallDisplayIcon={app}\qhagent.exe
OutputBaseFilename=qhagent-setup-{#AppVersion}

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "it"; MessagesFile: "compiler:Languages\Italian.isl"

[Files]
; first, because it is extracted before the installation, to check the code (32 bit runs everywhere)
Source: "{#Stage}\x86\qhagent.exe"; DestName: "qhagent-check.exe"; Flags: dontcopy
Source: "{#Stage}\x64\qhagent.exe"; DestDir: "{app}"; Check: Is64BitInstallMode; Flags: ignoreversion
Source: "{#Stage}\x64\plugins\*"; DestDir: "{app}\plugins"; Check: Is64BitInstallMode; Flags: ignoreversion
Source: "{#Stage}\x86\qhagent.exe"; DestDir: "{app}"; Check: not Is64BitInstallMode; Flags: ignoreversion
Source: "{#Stage}\x86\plugins\*"; DestDir: "{app}\plugins"; Check: not Is64BitInstallMode; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{cm:StatusShortcut}"; Filename: "{app}\qhagent.exe"; Parameters: "status --window"; Flags: runminimized

[CustomMessages]
en.StatusShortcut=qhagent status
it.StatusShortcut=Stato qhagent
en.CodeTitle=Activation code
it.CodeTitle=Codice di attivazione
en.CodeSubtitle=The code you received from your administrator
it.CodeSubtitle=Il codice che hai ricevuto dall'amministratore
en.CodeLabel=Paste the whole code here (it begins with QHA1). It can be used only once.
it.CodeLabel=Incolla qui tutto il codice (inizia con QHA1). Vale una volta sola.
en.ProxyLabel=Proxy (only if your administrator gave you one):
it.ProxyLabel=Proxy (solo se te lo ha indicato l'amministratore):
en.KeepTitle=This computer is already configured
it.KeepTitle=Questo computer è già configurato
en.KeepSubtitle=What do you want to do?
it.KeepSubtitle=Cosa vuoi fare?
en.KeepUpdate=Update qhagent and keep the current registration
it.KeepUpdate=Aggiornare qhagent e mantenere la registrazione attuale
en.KeepNew=Register this computer again, with a new activation code
it.KeepNew=Registrare di nuovo questo computer, con un nuovo codice di attivazione
en.CodeBad=The code is not valid. Copy it again, from beginning to end.%n%nDetail: %1
it.CodeBad=Il codice non è valido. Copialo di nuovo, dall'inizio alla fine.%n%nDettaglio: %1
en.CodeConfirm=This computer will be managed by:%n%n    %1%n%nand will be registered with the name:%n%n    %2%n%nThat server will receive the list of installed programs, hardware details and update state of this computer.%n%nIs that right? Continue only if you received the code from someone you trust.
it.CodeConfirm=Questo computer sarà gestito da:%n%n    %1%n%ne sarà registrato con il nome:%n%n    %2%n%nQuel server riceverà l'elenco dei programmi installati, i dati dell'hardware e lo stato degli aggiornamenti di questo computer.%n%nÈ corretto? Continua solo se hai ricevuto il codice da una persona di cui ti fidi.
en.Activating=Activating qhagent...
it.Activating=Attivazione di qhagent...
en.Contacting=Contacting the server...
it.Contacting=Contatto il server...
en.ActivateFailed=The configuration could not be written.%n%n%1
it.ActivateFailed=Non è stato possibile scrivere la configurazione.%n%n%1
en.ServiceFailed=The qhagent service could not be started.%n%n%1
it.ServiceFailed=Non è stato possibile avviare il servizio qhagent.%n%n%1
en.FinishedBad=The installation is not complete. Send this text to your administrator:
it.FinishedBad=L'installazione non è completa. Invia questo testo all'amministratore:
en.FinishedLater=You can see this again at any time from the Start menu: qhagent status.
it.FinishedLater=Puoi rivedere lo stato in ogni momento dal menu Start: Stato qhagent.
en.UninstallLogs=Do you also want to delete the logs?%n%nConfiguration, key and certificate of this computer are deleted in any case.
it.UninstallLogs=Vuoi eliminare anche i log?%n%nConfigurazione, chiave e certificato di questo computer vengono eliminati in ogni caso.

[Code]
var
  KeepPage: TInputOptionWizardPage;
  CodePage: TWizardPage;
  CodeMemo: TNewMemo;
  ProxyEdit: TNewEdit;
  FinishMemo: TNewMemo;
  Failure: String;       { what went wrong after the copy of the files }
  StatusText: String;    { what the agent says at the end }

function ConfigFile: String;
begin
  Result := ExpandConstant('{commonappdata}\qhagent\agent.toml');
end;

function AlreadyConfigured: Boolean;
begin
  Result := FileExists(ConfigFile);
end;

function LangParam: String;
begin
  Result := '--lang ' + ActiveLanguage;
end;

function JoinLines(const A: TArrayOfString): String;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to GetArrayLength(A) - 1 do begin
    if Result <> '' then Result := Result + #13#10;
    Result := Result + A[I];
  end;
end;

{ Run a program without a window. Output = standard output, or the error text when it fails. }
function RunProgram(const Exe, Params: String; var Output: String): Boolean;
var
  Code: Integer;
  O: TExecOutput;
begin
  Output := '';
  Result := False;
  try
    Result := ExecAndCaptureOutput(Exe, Params, '', SW_HIDE, ewWaitUntilTerminated, Code, O);
    if Result then begin
      Result := Code = 0;
      if Result then Output := JoinLines(O.StdOut) else Output := JoinLines(O.StdErr);
    end else
      Output := SysErrorMessage(Code);
  except
    Output := GetExceptionMessage;
  end;
  Log(Format('%s %s: ok=%d %s', [ExtractFileName(Exe), Params, Ord(Result), Output]));
end;

{ The code goes through a file: a command line can be read by every user of the computer. }
function CodeFile: String;
begin
  Result := ExpandConstant('{tmp}\code.txt');
end;

function NewCode: Boolean;
begin
  if WizardSilent then
    Result := ExpandConstant('{param:CODEFILE|}') <> ''
  else
    Result := (not AlreadyConfigured) or (KeepPage.SelectedValueIndex = 1);
end;

function Proxy: String;
begin
  if WizardSilent then
    Result := ExpandConstant('{param:PROXY|}')
  else
    Result := Trim(ProxyEdit.Text);
end;

function ValueOf(const Lines, Name: String): String;
var
  P: Integer;
begin
  Result := '';
  P := Pos(Name + '=', Lines);
  if P > 0 then begin
    Result := Copy(Lines, P + Length(Name) + 1, Length(Lines));
    P := Pos(#13, Result);
    if P > 0 then Result := Copy(Result, 1, P - 1);
  end;
end;

function CheckCode(var Info: String): Boolean;
begin
  ExtractTemporaryFile('qhagent-check.exe');
  Result := RunProgram(ExpandConstant('{tmp}\qhagent-check.exe'), 'activate --check --code-file "' + CodeFile + '"', Info);
end;

function InitializeSetup: Boolean;
var
  Info, Given: String;
begin
  Result := True;
  if not WizardSilent then Exit;
  Given := ExpandConstant('{param:CODEFILE|}');
  if Given = '' then begin
    Result := AlreadyConfigured;
    if not Result then Log('Unattended installation of a new computer: /CODEFILE is required');
    Exit;
  end;
  if not FileCopy(Given, CodeFile, False) then begin
    Log('Cannot read ' + Given);
    Result := False;
    Exit;
  end;
  Result := CheckCode(Info);
  if not Result then Log('Activation code refused: ' + Info);
end;

procedure InitializeWizard;
var
  L: TNewStaticText;
begin
  KeepPage := CreateInputOptionPage(wpWelcome, CustomMessage('KeepTitle'), CustomMessage('KeepSubtitle'), '', True, False);
  KeepPage.Add(CustomMessage('KeepUpdate'));
  KeepPage.Add(CustomMessage('KeepNew'));
  KeepPage.SelectedValueIndex := 0;

  CodePage := CreateCustomPage(KeepPage.ID, CustomMessage('CodeTitle'), CustomMessage('CodeSubtitle'));
  L := TNewStaticText.Create(CodePage);
  L.Parent := CodePage.Surface;
  L.AutoSize := False;
  L.WordWrap := True;
  L.Width := CodePage.SurfaceWidth;
  L.Height := ScaleY(28);
  L.Caption := CustomMessage('CodeLabel');

  CodeMemo := TNewMemo.Create(CodePage);
  CodeMemo.Parent := CodePage.Surface;
  CodeMemo.Top := L.Top + L.Height + ScaleY(4);
  CodeMemo.Width := CodePage.SurfaceWidth;
  CodeMemo.Height := CodePage.SurfaceHeight - CodeMemo.Top - ScaleY(56);
  CodeMemo.ScrollBars := ssVertical;
  CodeMemo.WantReturns := True;

  L := TNewStaticText.Create(CodePage);
  L.Parent := CodePage.Surface;
  L.Top := CodeMemo.Top + CodeMemo.Height + ScaleY(8);
  L.Caption := CustomMessage('ProxyLabel');
  ProxyEdit := TNewEdit.Create(CodePage);
  ProxyEdit.Parent := CodePage.Surface;
  ProxyEdit.Top := L.Top + ScaleY(18);
  ProxyEdit.Width := CodePage.SurfaceWidth;
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := False;
  if PageID = KeepPage.ID then
    Result := not AlreadyConfigured
  else if PageID = CodePage.ID then
    Result := not NewCode;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  Info: String;
begin
  Result := True;
  if (CurPageID <> CodePage.ID) or WizardSilent then Exit;
  SaveStringToFile(CodeFile, AnsiString(CodeMemo.Text), False);
  if not CheckCode(Info) then begin
    MsgBox(FmtMessage(CustomMessage('CodeBad'), [Info]), mbError, MB_OK);
    Result := False;
    Exit;
  end;
  Result := MsgBox(FmtMessage(CustomMessage('CodeConfirm'), [ValueOf(Info, 'server'), ValueOf(Info, 'agent_id')]), mbConfirmation, MB_YESNO) = IDYES;
end;

{ An update replaces files in use: the service stops first. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Exe, Output: String;
begin
  Result := '';
  Exe := ExpandConstant('{app}\qhagent.exe');
  if FileExists(Exe) then
    RunProgram(Exe, 'service stop', Output);   { fails if there is no service: nothing to stop }
end;

procedure Activate;
var
  Exe, Params, Output, F: String;
  Lines: TArrayOfString;
begin
  Exe := ExpandConstant('{app}\qhagent.exe');
  if NewCode then begin
    WizardForm.StatusLabel.Caption := CustomMessage('Activating');
    Params := 'activate --code-file "' + CodeFile + '"';
    if AlreadyConfigured then Params := Params + ' --replace';
    if Proxy <> '' then Params := Params + ' --proxy "' + Proxy + '"';
    if not RunProgram(Exe, Params, Output) then begin
      Failure := FmtMessage(CustomMessage('ActivateFailed'), [Output]);
      Exit;
    end;
  end;
  if not RunProgram(Exe, 'service install --start', Output) then begin
    Failure := FmtMessage(CustomMessage('ServiceFailed'), [Output]);
    Exit;
  end;
  WizardForm.StatusLabel.Caption := CustomMessage('Contacting');
  F := ExpandConstant('{tmp}\status.txt');
  if RunProgram(Exe, 'status --wait 45 ' + LangParam + ' --out "' + F + '"', Output) and LoadStringsFromFile(F, Lines) then begin
    StatusText := JoinLines(Lines);
    Log(StatusText);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep <> ssPostInstall then Exit;
  Activate;
  DeleteFile(CodeFile);
  if Failure <> '' then begin
    Log(Failure);
    SuppressibleMsgBox(Failure, mbCriticalError, MB_OK, IDOK);
  end;
end;

function GetCustomSetupExitCode: Integer;
begin
  if Failure <> '' then Result := 10 else Result := 0;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if CurPageID <> wpFinished then Exit;
  { a text box, so that the fingerprint can be copied }
  if FinishMemo = nil then begin
    FinishMemo := TNewMemo.Create(WizardForm);
    FinishMemo.Parent := WizardForm.FinishedPage;
    FinishMemo.ReadOnly := True;
    FinishMemo.ScrollBars := ssVertical;
    FinishMemo.TabStop := False;
  end;
  WizardForm.FinishedLabel.AutoSize := False;
  WizardForm.FinishedLabel.Height := ScaleY(32);
  if Failure <> '' then begin
    WizardForm.FinishedLabel.Caption := CustomMessage('FinishedBad');
    FinishMemo.Text := Failure;
  end else begin
    WizardForm.FinishedLabel.Caption := CustomMessage('FinishedLater');
    FinishMemo.Text := StatusText;
  end;
  FinishMemo.Left := WizardForm.FinishedLabel.Left;
  FinishMemo.Width := WizardForm.FinishedLabel.Width;
  FinishMemo.Top := WizardForm.FinishedLabel.Top + WizardForm.FinishedLabel.Height + ScaleY(8);
  FinishMemo.Height := WizardForm.FinishedPage.ClientHeight - FinishMemo.Top - ScaleY(12);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Params, Output: String;
begin
  if CurUninstallStep <> usUninstall then Exit;
  Params := 'service uninstall --purge';
  if SuppressibleMsgBox(CustomMessage('UninstallLogs'), mbConfirmation, MB_YESNO, IDYES) = IDNO then
    Params := Params + ' --keep-logs';
  RunProgram(ExpandConstant('{app}\qhagent.exe'), Params, Output);
end;
