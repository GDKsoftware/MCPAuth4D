unit MCPAuth.Identity.Exceptions;

interface

uses
  System.SysUtils;

type
  EAccessDenied = class(Exception);
  EUserNotFound = class(Exception);
  ELinkedAccountNotFound = class(Exception);
  ELoginIdentityTaken = class(Exception);

  ELinkedAccountNeedsReconnect = class(Exception)
  private
    FReason: string;

  public
    constructor Create(const Reason: string);

    // 'revoked' or 'missing_scopes'
    property Reason: string read FReason;
  end;

  // The upstream provider rejects the refresh token of the account the user signs in with.
  ELoginIdentityRevoked = class(ELinkedAccountNeedsReconnect);

implementation

{ ELinkedAccountNeedsReconnect }

constructor ELinkedAccountNeedsReconnect.Create(const Reason: string);
begin
  inherited CreateFmt('The linked account needs to be reconnected (%s)', [Reason]);

  FReason := Reason;
end;

end.
