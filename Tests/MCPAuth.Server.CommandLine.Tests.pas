unit MCPAuth.Server.CommandLine.Tests;

interface

uses
  System.SysUtils,
  DUnitX.TestFramework;

type
  [TestFixture]
  TServerCommandLineTests = class
  private
    class function LineAsRead(const Bytes: TBytes; const CodePage: Cardinal): string; static;
    class function Utf8BytesWithByteOrderMarks(const Text: string; const MarkCount: Integer): TBytes; static;

  public
    [Test]
    [TestCase('AnsiOneMark', '1252,1')]
    [TestCase('Utf8OneMark', '65001,1')]
    [TestCase('AnsiTwoMarks', '1252,2')]
    [TestCase('Utf8TwoMarks', '65001,2')]
    procedure SecretFromInputLineIgnoresByteOrderMarks(const CodePage: Cardinal; const MarkCount: Integer);

    [Test]
    procedure SecretFromInputLineReadsUtf8AfterByteOrderMark;

    [Test]
    procedure SecretFromInputLineWithoutByteOrderMarkKeepsInputCodePage;
  end;

implementation

uses
  MCPAuth.Server.CommandLine;

const
  AnsiCodePage = 1252;
  Secret = 'secret-one';
  AnsiSecret = 's'#$00E9'cret';
  NonAsciiSecret = 's'#$00E9'cret-'#$0141#$00F3'd'#$017A;

{ TServerCommandLineTests }

class function TServerCommandLineTests.LineAsRead(const Bytes: TBytes; const CodePage: Cardinal): string;
begin
  const InputEncoding = TEncoding.GetEncoding(CodePage);
  try
    Result := InputEncoding.GetString(Bytes);
  finally
    InputEncoding.Free;
  end;
end;

class function TServerCommandLineTests.Utf8BytesWithByteOrderMarks(const Text: string; const MarkCount: Integer): TBytes;
begin
  const Utf8Preamble = TEncoding.UTF8.GetPreamble;
  Result := [];
  for var Mark := 1 to MarkCount do
  begin
    Result := Result + Utf8Preamble;
  end;

  const TextBytes = TEncoding.UTF8.GetBytes(Text + #13);
  Result := Result + TextBytes;
end;

procedure TServerCommandLineTests.SecretFromInputLineIgnoresByteOrderMarks(const CodePage: Cardinal; const MarkCount: Integer);
begin
  const Bytes = Utf8BytesWithByteOrderMarks(Secret, MarkCount);
  const Line = LineAsRead(Bytes, CodePage);

  const Actual = TServerCommandLine.SecretFromInputLine(Line, CodePage);

  Assert.AreEqual(Secret, Actual);
end;

procedure TServerCommandLineTests.SecretFromInputLineReadsUtf8AfterByteOrderMark;
begin
  const Bytes = Utf8BytesWithByteOrderMarks(NonAsciiSecret, 1);
  const Line = LineAsRead(Bytes, AnsiCodePage);

  const Actual = TServerCommandLine.SecretFromInputLine(Line, AnsiCodePage);

  Assert.AreEqual(NonAsciiSecret, Actual);
end;

procedure TServerCommandLineTests.SecretFromInputLineWithoutByteOrderMarkKeepsInputCodePage;
begin
  const Line = LineAsRead([$73, $E9, $63, $72, $65, $74, $0D], AnsiCodePage);

  const Actual = TServerCommandLine.SecretFromInputLine(Line, AnsiCodePage);

  Assert.AreEqual(AnsiSecret, Actual);
end;

end.
