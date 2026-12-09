unit MCPAuth.Secret.OpenSsl;

interface

uses
  System.SysUtils,
  TaurusTLS_Random;

type
  TOpenSsl = class
  private
    class function RandomBytes(const Generator: TTaurusTLS_Random; const Count: Integer): TBytes; static;

  public
    class procedure EnsureLoaded; static;
    class function PrivateRandomBytes(const Count: Integer): TBytes; static;
    class function PublicRandomBytes(const Count: Integer): TBytes; static;
  end;

implementation

uses
  TaurusTLSLoader,
  TaurusTLSExceptionHandlers,
  TaurusTLSHeaders_types,
  MCPAuth.Secret.Interfaces;

resourcestring
  OpenSslNotLoaded = 'The OpenSSL 3 libraries (libcrypto, libssl) could not be loaded';
  RandomBytesFailed = 'OpenSSL could not generate random bytes';

{ TOpenSsl }

class procedure TOpenSsl.EnsureLoaded;
begin
  const Loader = GetOpenSSLLoader;
  const IsLoaded = (Assigned(Loader) and Loader.Load);
  if not IsLoaded then
    raise ESecretError.Create(OpenSslNotLoaded);
end;

class function TOpenSsl.PrivateRandomBytes(const Count: Integer): TBytes;
begin
  Result := RandomBytes(TTaurusTLS_Random.PrivateRandom, Count);
end;

class function TOpenSsl.PublicRandomBytes(const Count: Integer): TBytes;
begin
  Result := RandomBytes(TTaurusTLS_Random.PublicRandom, Count);
end;

class function TOpenSsl.RandomBytes(const Generator: TTaurusTLS_Random; const Count: Integer): TBytes;
begin
  EnsureLoaded;

  try
    Result := Generator.Random(Count);
  except
    on ETaurusTLSError do
      raise ESecretError.Create(RandomBytesFailed);
  end;
end;

end.
