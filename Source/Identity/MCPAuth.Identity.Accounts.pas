unit MCPAuth.Identity.Accounts;

interface

uses
  System.SyncObjs,
  Spring.Collections,
  MCPAuth.Clock.Interfaces,
  MCPAuth.Secret.Interfaces,
  MCPAuth.Identity.Types,
  MCPAuth.Identity.Interfaces,
  MCPAuth.Identity.Access.Interfaces,
  MCPAuth.Upstream.Types,
  MCPAuth.Upstream.Interfaces;

type
  TLinkedAccounts = class(TInterfacedObject, ILinkedAccounts)
  private
    FUsers: IUserRepository;
    FIdentities: ILoginIdentityRepository;
    FAccounts: ILinkedAccountRepository;
    FProtector: ISecretProtector;
    FPolicy: IAccessPolicy;
    FProviders: IUpstreamProviders;
    FClock: IClock;
    // Per account of a user, one access token for each set of scopes a resource asks for.
    FTokenCache: IDictionary<string, IDictionary<string, TUpstreamAccessToken>>;
    FCacheLock: TCriticalSection;
    FAccountLocks: IDictionary<string, TCriticalSection>;
    FAccountLocksLock: TCriticalSection;

    class function NewUserId: string; static;
    class function RefreshTokenContext(const UserId: string; const Key: TAccountKey): string; static;
    class function IdentityLockName(const Key: TAccountKey): string; static;
    class function ScopeSetName(const Scopes: TArray<string>): string; static;
    class function MergeGrantedScopes(const GrantedScopes: string; const RequestedScopes: TArray<string>; const ReturnedScopes: string): string; static;

    function ResolveOrCreateUserLocked(const Tokens: TUpstreamTokens): TAuthUser;
    function SignInKnownIdentity(const Existing: TLoginIdentity; const Identity: TUpstreamIdentity): TAuthUser;
    function CreateUserWithIdentity(const Identity: TUpstreamIdentity): TAuthUser;
    procedure GuardAllowed(const Identity: TUpstreamIdentity);
    function GetUser(const UserId: string): TAuthUser;
    function CreateUser(const Identity: TUpstreamIdentity): TAuthUser;
    function SaveAccount(const UserId: string; const Tokens: TUpstreamTokens): TLinkedAccount;
    function StoreAccount(const UserId: string; const Tokens: TUpstreamTokens): TLinkedAccount;

    function LockFor(const Context: string): TCriticalSection;
    function FindOwnAccount(const UserId: string; const Key: TAccountKey): TLinkedAccount;
    procedure GuardNotMarkedForReconnect(const Account: TLinkedAccount);
    procedure GuardScopesGranted(const Account: TLinkedAccount; const RequiredScopes: TArray<string>);
    function TryGetCachedToken(const Context, ScopeSet: string; out Token: TUpstreamAccessToken): Boolean;
    procedure StoreCachedToken(const Context, ScopeSet: string; const Token: TUpstreamAccessToken);
    procedure RemoveCachedTokens(const Context: string);
    function RefreshAccessToken(const Account: TLinkedAccount; const Context: string; const Scopes: TArray<string>): TUpstreamAccessToken;
    function RequestUpstreamTokens(const Account: TLinkedAccount; const RefreshToken: string; const Scopes: TArray<string>): TUpstreamTokens;
    procedure MarkNeedsReconnect(const Account: TLinkedAccount; const Context: string);
    function IsLoginIdentity(const Account: TLinkedAccount): Boolean;
    procedure StoreRefreshedAccount(const Account: TLinkedAccount; const Context, CurrentRefreshToken: string; const RequestedScopes: TArray<string>; const Tokens: TUpstreamTokens);

  public
    constructor Create(const Users: IUserRepository; const Identities: ILoginIdentityRepository; const Accounts: ILinkedAccountRepository; const Protector: ISecretProtector; const Policy: IAccessPolicy; const Providers: IUpstreamProviders; const Clock: IClock);
    destructor Destroy; override;

    function ResolveOrCreateUser(const Tokens: TUpstreamTokens): TAuthUser;
    function Link(const UserId: string; const Tokens: TUpstreamTokens): TLinkedAccount;
    function ListForUser(const UserId: string): IReadOnlyList<TLinkedAccount>;
    function GetAccessToken(const UserId: string; const Key: TAccountKey; const RequiredScopes: TArray<string>): TUpstreamAccessToken;
    procedure Unlink(const UserId: string; const Key: TAccountKey);
  end;

implementation

uses
  System.SysUtils,
  System.StrUtils,
  System.DateUtils,
  MCPAuth.Identity.Exceptions,
  MCPAuth.Upstream.Exceptions;

const
  ExpiryMarginSeconds = 60;
  ReasonRevoked = 'revoked';
  ReasonMissingScopes = 'missing_scopes';
  AlwaysGrantedScopes: array[0..3] of string = ('openid', 'profile', 'offline_access', 'email');
  IdentityLockFormat = 'identity|%s';
  ScopeSeparator = ' ';

{ TLinkedAccounts }

class function TLinkedAccounts.NewUserId: string;
begin
  const Guid = TGUID.NewGuid;
  const GuidText = Guid.ToString;

  Result := GuidText.Substring(1, GuidText.Length - 2);
end;

class function TLinkedAccounts.RefreshTokenContext(const UserId: string; const Key: TAccountKey): string;
begin
  Result := Format('%s|%s', [UserId, Key.Value]);
end;

class function TLinkedAccounts.IdentityLockName(const Key: TAccountKey): string;
begin
  Result := Format(IdentityLockFormat, [Key.Value]);
end;

class function TLinkedAccounts.ScopeSetName(const Scopes: TArray<string>): string;
begin
  const Names = TCollections.CreateSet<string>;
  for var Scope in Scopes do
  begin
    Names.Add(Scope.ToLowerInvariant);
  end;

  const OrderedNames = Names.Ordered.ToArray;
  Result := string.Join(ScopeSeparator, OrderedNames);
end;

class function TLinkedAccounts.MergeGrantedScopes(const GrantedScopes: string; const RequestedScopes: TArray<string>; const ReturnedScopes: string): string;
begin
  // A response without a scope says nothing about the grant.
  if ReturnedScopes.Trim.IsEmpty then
    Exit(GrantedScopes);

  const Returned = ReturnedScopes.Split([ScopeSeparator], TStringSplitOptions.ExcludeEmpty);
  const Granted = GrantedScopes.Split([ScopeSeparator], TStringSplitOptions.ExcludeEmpty);
  var Merged: TArray<string> := [];

  // The response only covers the requested scopes: one of them that it leaves out is gone from the grant,
  // a scope that was not requested stays granted.
  for var Scope in Granted do
  begin
    const IsAlwaysGranted = MatchText(Scope, AlwaysGrantedScopes);
    const IsWithdrawn = (MatchText(Scope, RequestedScopes) and not MatchText(Scope, Returned) and not IsAlwaysGranted);
    if not IsWithdrawn then
      Merged := Merged + [Scope];
  end;

  for var Scope in Returned do
  begin
    const IsKnown = MatchText(Scope, Merged);
    if not IsKnown then
      Merged := Merged + [Scope];
  end;

  Result := string.Join(ScopeSeparator, Merged);
end;

constructor TLinkedAccounts.Create(const Users: IUserRepository; const Identities: ILoginIdentityRepository; const Accounts: ILinkedAccountRepository; const Protector: ISecretProtector; const Policy: IAccessPolicy; const Providers: IUpstreamProviders; const Clock: IClock);
begin
  inherited Create;

  FUsers := Users;
  FIdentities := Identities;
  FAccounts := Accounts;
  FProtector := Protector;
  FPolicy := Policy;
  FProviders := Providers;
  FClock := Clock;
  FTokenCache := TCollections.CreateDictionary<string, IDictionary<string, TUpstreamAccessToken>>;
  FCacheLock := TCriticalSection.Create;
  FAccountLocks := TCollections.CreateDictionary<string, TCriticalSection>([doOwnsValues]);
  FAccountLocksLock := TCriticalSection.Create;
end;

destructor TLinkedAccounts.Destroy;
begin
  FAccountLocks := nil;
  FAccountLocksLock.Free;
  FCacheLock.Free;

  inherited;
end;

function TLinkedAccounts.ResolveOrCreateUser(const Tokens: TUpstreamTokens): TAuthUser;
begin
  GuardAllowed(Tokens.Identity);

  // Two first sign-ins of the same account at once would otherwise both create a user.
  const IdentityLock = LockFor(IdentityLockName(Tokens.Identity.Key));
  IdentityLock.Enter;
  try
    Result := ResolveOrCreateUserLocked(Tokens);
  finally
    IdentityLock.Leave;
  end;

  SaveAccount(Result.Id, Tokens);
end;

function TLinkedAccounts.ResolveOrCreateUserLocked(const Tokens: TUpstreamTokens): TAuthUser;
begin
  var Existing: TLoginIdentity;
  if FIdentities.TryFind(Tokens.Identity.Key, Existing) then
    Exit(SignInKnownIdentity(Existing, Tokens.Identity));

  try
    Result := CreateUserWithIdentity(Tokens.Identity);
  except
    // Another process created the identity between the lookup and the save.
    on ELoginIdentityTaken do
    begin
      if not FIdentities.TryFind(Tokens.Identity.Key, Existing) then
        raise;

      Result := SignInKnownIdentity(Existing, Tokens.Identity);
    end;
  end;
end;

function TLinkedAccounts.SignInKnownIdentity(const Existing: TLoginIdentity; const Identity: TUpstreamIdentity): TAuthUser;
begin
  Result := GetUser(Existing.UserId);

  var Updated := Existing;
  Updated.UserName       := Identity.UserName;
  Updated.LastLoginAtUtc := FClock.NowUtc;
  FIdentities.Save(Updated);
end;

function TLinkedAccounts.CreateUserWithIdentity(const Identity: TUpstreamIdentity): TAuthUser;
begin
  Result := CreateUser(Identity);

  var LoginIdentity := Default(TLoginIdentity);
  LoginIdentity.Key            := Identity.Key;
  LoginIdentity.UserId         := Result.Id;
  LoginIdentity.UserName       := Identity.UserName;
  LoginIdentity.CreatedAtUtc   := Result.CreatedAtUtc;
  LoginIdentity.LastLoginAtUtc := Result.CreatedAtUtc;
  try
    FIdentities.Save(LoginIdentity);
  except
    // Another process created the identity first; the user made for it here would stay behind without one.
    on ELoginIdentityTaken do
    begin
      FUsers.Delete(Result.Id);
      raise;
    end;
  end;
end;

function TLinkedAccounts.Link(const UserId: string; const Tokens: TUpstreamTokens): TLinkedAccount;
begin
  GuardAllowed(Tokens.Identity);
  GetUser(UserId);

  Result := SaveAccount(UserId, Tokens);
end;

function TLinkedAccounts.ListForUser(const UserId: string): IReadOnlyList<TLinkedAccount>;
begin
  Result := FAccounts.ListForUser(UserId);
end;

function TLinkedAccounts.GetAccessToken(const UserId: string; const Key: TAccountKey; const RequiredScopes: TArray<string>): TUpstreamAccessToken;
begin
  const Context = RefreshTokenContext(UserId, Key);
  const ScopeSet = ScopeSetName(RequiredScopes);

  const Account = FindOwnAccount(UserId, Key);
  GuardNotMarkedForReconnect(Account);
  GuardScopesGranted(Account, RequiredScopes);
  if TryGetCachedToken(Context, ScopeSet, Result) then
    Exit;

  const AccountLock = LockFor(Context);
  AccountLock.Enter;
  try
    // A concurrent caller may have refreshed while this one waited for the lock.
    if TryGetCachedToken(Context, ScopeSet, Result) then
      Exit;

    // Read again: the account may have changed or been removed in the meantime.
    const CurrentAccount = FindOwnAccount(UserId, Key);
    GuardNotMarkedForReconnect(CurrentAccount);
    GuardScopesGranted(CurrentAccount, RequiredScopes);
    Result := RefreshAccessToken(CurrentAccount, Context, RequiredScopes);
  finally
    AccountLock.Leave;
  end;
end;

procedure TLinkedAccounts.Unlink(const UserId: string; const Key: TAccountKey);
begin
  const Context = RefreshTokenContext(UserId, Key);

  const AccountLock = LockFor(Context);
  AccountLock.Enter;
  try
    FindOwnAccount(UserId, Key);

    FAccounts.Delete(UserId, Key);
    RemoveCachedTokens(Context);
  finally
    AccountLock.Leave;
  end;
end;

procedure TLinkedAccounts.GuardAllowed(const Identity: TUpstreamIdentity);
begin
  if not FPolicy.IsAllowed(Identity) then
    raise EAccessDenied.Create('This account is not allowed to sign in');
end;

function TLinkedAccounts.GetUser(const UserId: string): TAuthUser;
begin
  if not FUsers.TryGet(UserId, Result) then
    raise EUserNotFound.Create('The user does not exist');
end;

function TLinkedAccounts.CreateUser(const Identity: TUpstreamIdentity): TAuthUser;
begin
  Result := Default(TAuthUser);
  Result.Id           := NewUserId;
  Result.DisplayName  := Identity.DisplayName;
  Result.CreatedAtUtc := FClock.NowUtc;

  FUsers.Save(Result);
end;

function TLinkedAccounts.SaveAccount(const UserId: string; const Tokens: TUpstreamTokens): TLinkedAccount;
begin
  // The same lock as refresh and unlink of this account of this user.
  const AccountLock = LockFor(RefreshTokenContext(UserId, Tokens.Identity.Key));
  AccountLock.Enter;
  try
    Result := StoreAccount(UserId, Tokens);
  finally
    AccountLock.Leave;
  end;
end;

function TLinkedAccounts.StoreAccount(const UserId: string; const Tokens: TUpstreamTokens): TLinkedAccount;
begin
  const NowUtc = FClock.NowUtc;
  const Key = Tokens.Identity.Key;

  const IsKnownAccount = FAccounts.TryFind(UserId, Key, Result);
  if not IsKnownAccount then
  begin
    Result := Default(TLinkedAccount);
    Result.Key := Key;
    Result.LinkedAtUtc := NowUtc;
  end;

  Result.UserId       := UserId;
  Result.DisplayName  := Tokens.Identity.DisplayName;
  Result.UserName     := Tokens.Identity.UserName;
  Result.UpdatedAtUtc := NowUtc;

  // A provider may leave out the refresh token; the stored one then stays, and so do its scopes and
  // its reconnect flag, which describe that stored token.
  const HasRefreshToken = not Tokens.RefreshToken.IsEmpty;
  if HasRefreshToken or not IsKnownAccount then
  begin
    Result.GrantedScopes  := Tokens.Scope;
    Result.NeedsReconnect := False;
  end;

  if HasRefreshToken then
  begin
    const Context = RefreshTokenContext(UserId, Key);
    Result.ProtectedRefreshToken := FProtector.Protect(Tokens.RefreshToken, Context);
  end;

  FAccounts.Save(Result);
end;

function TLinkedAccounts.LockFor(const Context: string): TCriticalSection;
begin
  FAccountLocksLock.Enter;
  try
    if not FAccountLocks.TryGetValue(Context, Result) then
    begin
      Result := TCriticalSection.Create;
      FAccountLocks.Add(Context, Result);
    end;
  finally
    FAccountLocksLock.Leave;
  end;
end;

function TLinkedAccounts.FindOwnAccount(const UserId: string; const Key: TAccountKey): TLinkedAccount;
begin
  if not FAccounts.TryFind(UserId, Key, Result) then
    raise ELinkedAccountNotFound.Create('The linked account does not exist');
end;

procedure TLinkedAccounts.GuardNotMarkedForReconnect(const Account: TLinkedAccount);
begin
  if Account.NeedsReconnect then
    raise ELinkedAccountNeedsReconnect.Create(ReasonRevoked);
end;

procedure TLinkedAccounts.GuardScopesGranted(const Account: TLinkedAccount; const RequiredScopes: TArray<string>);
begin
  const Granted = Account.GrantedScopes.ToLowerInvariant.Split([ScopeSeparator], TStringSplitOptions.ExcludeEmpty);

  for var Scope in RequiredScopes do
  begin
    const Wanted = Scope.ToLowerInvariant;
    const IsAlwaysGranted = MatchStr(Wanted, AlwaysGrantedScopes);
    const IsGranted = (IsAlwaysGranted or MatchStr(Wanted, Granted));
    if not IsGranted then
      raise ELinkedAccountNeedsReconnect.Create(ReasonMissingScopes);
  end;
end;

function TLinkedAccounts.TryGetCachedToken(const Context, ScopeSet: string; out Token: TUpstreamAccessToken): Boolean;
begin
  FCacheLock.Enter;
  try
    var AccountTokens: IDictionary<string, TUpstreamAccessToken>;
    const IsCached = (FTokenCache.TryGetValue(Context, AccountTokens) and AccountTokens.TryGetValue(ScopeSet, Token));
    const ValidUntilUtc = IncSecond(FClock.NowUtc, ExpiryMarginSeconds);

    Result := (IsCached and (Token.ExpiresAtUtc > ValidUntilUtc));
  finally
    FCacheLock.Leave;
  end;
end;

procedure TLinkedAccounts.StoreCachedToken(const Context, ScopeSet: string; const Token: TUpstreamAccessToken);
begin
  FCacheLock.Enter;
  try
    var AccountTokens: IDictionary<string, TUpstreamAccessToken>;
    if not FTokenCache.TryGetValue(Context, AccountTokens) then
    begin
      AccountTokens := TCollections.CreateDictionary<string, TUpstreamAccessToken>;
      FTokenCache.Add(Context, AccountTokens);
    end;

    AccountTokens[ScopeSet] := Token;
  finally
    FCacheLock.Leave;
  end;
end;

procedure TLinkedAccounts.RemoveCachedTokens(const Context: string);
begin
  FCacheLock.Enter;
  try
    FTokenCache.Remove(Context);
  finally
    FCacheLock.Leave;
  end;
end;

function TLinkedAccounts.RefreshAccessToken(const Account: TLinkedAccount; const Context: string; const Scopes: TArray<string>): TUpstreamAccessToken;
begin
  const CurrentRefreshToken = FProtector.Unprotect(Account.ProtectedRefreshToken, Context);

  var Tokens: TUpstreamTokens;
  try
    Tokens := RequestUpstreamTokens(Account, CurrentRefreshToken, Scopes);
  except
    on EUpstreamGrantRevoked do
    begin
      MarkNeedsReconnect(Account, Context);
      if IsLoginIdentity(Account) then
        raise ELoginIdentityRevoked.Create(ReasonRevoked);

      raise ELinkedAccountNeedsReconnect.Create(ReasonRevoked);
    end;
  end;

  StoreRefreshedAccount(Account, Context, CurrentRefreshToken, Scopes, Tokens);

  Result.AccessToken := Tokens.AccessToken;
  Result.ExpiresAtUtc := Tokens.ExpiresAtUtc;
  StoreCachedToken(Context, ScopeSetName(Scopes), Result);
end;

function TLinkedAccounts.RequestUpstreamTokens(const Account: TLinkedAccount; const RefreshToken: string; const Scopes: TArray<string>): TUpstreamTokens;
begin
  var Provider: IUpstreamProvider;
  if not FProviders.TryGet(Account.Key.Provider, Provider) then
    raise EUpstreamError.Create('The upstream provider of the account is not registered');

  Result := Provider.Refresh(RefreshToken, Scopes);
end;

procedure TLinkedAccounts.MarkNeedsReconnect(const Account: TLinkedAccount; const Context: string);
begin
  var Marked := Account;
  Marked.NeedsReconnect := True;
  Marked.UpdatedAtUtc := FClock.NowUtc;
  FAccounts.Save(Marked);

  RemoveCachedTokens(Context);
end;

function TLinkedAccounts.IsLoginIdentity(const Account: TLinkedAccount): Boolean;
begin
  var Identity: TLoginIdentity;
  const IsKnownIdentity = FIdentities.TryFind(Account.Key, Identity);

  Result := (IsKnownIdentity and (Identity.UserId = Account.UserId));
end;

procedure TLinkedAccounts.StoreRefreshedAccount(const Account: TLinkedAccount; const Context, CurrentRefreshToken: string; const RequestedScopes: TArray<string>; const Tokens: TUpstreamTokens);
begin
  // A provider may leave out the refresh token; the current one then stays valid.
  const HasNewRefreshToken = not Tokens.RefreshToken.IsEmpty;
  const IsRewrapNeeded = FProtector.NeedsRewrap(Account.ProtectedRefreshToken);

  // A scope an administrator removed from the grant then shows up as missing_scopes.
  const GrantedScopes = MergeGrantedScopes(Account.GrantedScopes, RequestedScopes, Tokens.Scope);
  const HasChangedScopes = (GrantedScopes <> Account.GrantedScopes);
  const IsStoreNeeded = (HasNewRefreshToken or IsRewrapNeeded or HasChangedScopes);
  if not IsStoreNeeded then
    Exit;

  var Updated := Account;
  Updated.GrantedScopes := GrantedScopes;

  if HasNewRefreshToken then
  begin
    Updated.ProtectedRefreshToken := FProtector.Protect(Tokens.RefreshToken, Context);
  end
  else
  begin
    Updated.ProtectedRefreshToken := FProtector.Protect(CurrentRefreshToken, Context);
  end;
  Updated.UpdatedAtUtc := FClock.NowUtc;

  FAccounts.Save(Updated);
end;

end.
