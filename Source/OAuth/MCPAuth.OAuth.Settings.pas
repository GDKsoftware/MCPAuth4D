unit MCPAuth.OAuth.Settings;

interface

type
  TMCPAuthSettings = record
    Issuer: string;
    Scope: string;
    AccessTokenSeconds: Integer;
    RefreshTokenDays: Integer;
    // How long a grant (a token family) lasts from its authorization, however often it is refreshed. 0 sets no limit.
    GrantLifetimeDays: Integer;
    CodeSeconds: Integer;
    PendingSeconds: Integer;
    // The number of sign-ins that may wait for their upstream callback at once. 0 sets no limit.
    MaxPendingSignIns: Integer;
    // The longest state value an authorization request may carry. 0 sets no limit.
    MaxStateLength: Integer;
    SessionHours: Integer;
    ExtraRedirectUris: TArray<string>;
    ProjectTemplatesPath: string;
    LibraryTemplatesPath: string;
    SecureCookies: Boolean;
    IntrospectionCacheSeconds: Integer;

    class function Defaults(const Issuer: string): TMCPAuthSettings; static;
  end;

implementation

{ TMCPAuthSettings }

class function TMCPAuthSettings.Defaults(const Issuer: string): TMCPAuthSettings;
begin
  Result := Default(TMCPAuthSettings);
  Result.Issuer                    := Issuer;
  Result.Scope                     := 'mcp';
  Result.AccessTokenSeconds        := 3600;
  Result.RefreshTokenDays          := 30;
  Result.GrantLifetimeDays         := 90;
  Result.CodeSeconds               := 300;
  Result.PendingSeconds            := 600;
  Result.MaxPendingSignIns         := 20000;
  Result.MaxStateLength            := 1024;
  Result.SessionHours              := 12;
  Result.SecureCookies             := True;
  Result.IntrospectionCacheSeconds := 60;
end;

end.
