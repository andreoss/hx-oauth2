module Hx.OAuth2.Server.Token (
  Vault (..),
  Issued (..),
  Grant (..),
  issue,
  exchange,
  renew,
  grantDirectly,
) where

import Control.Monad (forM_)
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Hx.OAuth2.Core.Client (
  Client (..),
  GrantType (..),
  allowsGrant,
  isPublic,
 )
import Hx.OAuth2.Core.Detail (AuthorizationDetails, noDetails)
import Hx.OAuth2.Core.Entropy (MonadEntropy)
import Hx.OAuth2.Core.Error (
  ErrorCode (..),
  OAuthError,
  describe,
  oauthError,
 )
import Hx.OAuth2.Core.Request (
  AuthorizationCodeRequest (..),
  DirectRequest (..),
  RefreshRequest (..),
 )
import Hx.OAuth2.Core.Scope (Scopes)
import Hx.OAuth2.Core.Scope qualified as Scope
import Hx.OAuth2.Core.Time (
  Instant,
  Lifetimes (..),
  MonadClock (..),
  Seconds,
  expiresAt,
 )
import Hx.OAuth2.Core.Types (
  AccessToken (..),
  Acr,
  ClientId (..),
  FamilyId (..),
  Fingerprint,
  Issuer,
  Jti (..),
  RefreshToken (..),
  ResourceIndicator,
  Sensitive (..),
  Subject (..),
 )
import Hx.OAuth2.Jose.Digest (challengeOf)
import Hx.OAuth2.Server.Issue (fingerprintOf, freshSecret)
import Hx.OAuth2.Server.Mint (Claims (..), Minter (..))
import Hx.OAuth2.Store.Ports (
  CodeOutcome (..),
  CodeStore (..),
  RefreshOutcome (..),
  RefreshStore (..),
  StoredCode (..),
  StoredRefresh (..),
  StoredToken (..),
  TokenStore (..),
 )

data Vault m = Vault
  { vaultCodes :: CodeStore m
  , vaultTokens :: TokenStore m
  , vaultRefresh :: RefreshStore m
  , vaultMinter :: Minter m
  , vaultIssuer :: Issuer
  }

data Issued = Issued
  { issuedAccessToken :: AccessToken
  , issuedRefreshToken :: Maybe RefreshToken
  , issuedKind :: Maybe Text
  , issuedBinding :: Maybe Text
  , issuedExpiresIn :: Seconds
  , issuedScope :: Scopes
  }
  deriving stock (Show)

refused :: OAuthError
refused = describe "the grant is not usable" (oauthError InvalidGrant)

exchange
  :: (MonadClock m, MonadEntropy m)
  => Vault m
  -> Lifetimes
  -> Client
  -> Maybe Text
  -> AuthorizationCodeRequest
  -> m (Either OAuthError Issued)
exchange vault lifetimes client binding request = do
  current <- now
  outcome <- consumeCode (vaultCodes vault) fingerprint current
  case outcome of
    CodeUnknown -> pure (Left refused)
    CodeExpired -> pure (Left refused)
    CodeReplayed issued -> do
      forM_ issued (withdrawIssued vault current)
      pure (Left refused)
    CodeFresh code
      | codeClient code /= clientIdentifier client -> pure (Left refused)
      | codeRedirect code /= exchangedRedirect request -> pure (Left refused)
      | challengeOf (exchangedVerifier request) /= codeChallenge code ->
          pure (Left refused)
      | not (null (exchangedResources request))
      , exchangedResources request /= codeResources code ->
          pure (Left unbound)
      | otherwise -> do
          family <- FamilyId <$> freshSecret
          issued <-
            issue
              vault
              lifetimes
              current
              Grant
                { grantFamily = family
                , grantOwner = codeClient code
                , grantActor = Nothing
                , grantSubject = Just (codeSubject code)
                , grantScope = codeScope code
                , grantResources = codeResources code
                , grantDetails = codeDetails code
                , grantContext = codeContext code
                , grantAuthenticatedAt = codeAuthenticatedAt code
                , grantRenewable = allowsGrant RefreshTokenGrantType client
                , grantConfirmation = binding
                }
          recordIssued
            (vaultCodes vault)
            fingerprint
            (fingerprintOf (reveal (issuedAccessToken issued)))
          forM_ (issuedRefreshToken issued) $
            recordIssued (vaultCodes vault) fingerprint . fingerprintOf . reveal
          pure (Right issued)
 where
  fingerprint = fingerprintOf (reveal (exchangedCode request))

withdrawIssued :: (Monad m) => Vault m -> Instant -> Fingerprint -> m ()
withdrawIssued vault current held = do
  outcome <- consumeRefresh (vaultRefresh vault) held current
  case outcome of
    RefreshFresh found -> lineage (refreshFamily found)
    RefreshReplayed family -> lineage family
    _ -> deleteToken (vaultTokens vault) held
 where
  lineage family = do
    tokens <- revokeFamily (vaultRefresh vault) family
    forM_ tokens (deleteToken (vaultTokens vault))

renew
  :: (MonadClock m, MonadEntropy m)
  => Vault m
  -> Lifetimes
  -> Client
  -> RefreshRequest
  -> m (Either OAuthError Issued)
renew vault lifetimes client request = do
  current <- now
  outcome <- consumeRefresh (vaultRefresh vault) fingerprint current
  case outcome of
    RefreshUnknown -> pure (Left refused)
    RefreshExpired -> pure (Left refused)
    RefreshReplayed family -> revoke family
    RefreshFresh held
      | refreshClient held /= clientIdentifier client ->
          revoke (refreshFamily held)
      | not (asked `Scope.isSubsetOf` refreshScope held) ->
          pure (Left (describe "scope exceeds the grant" (oauthError InvalidScope)))
      | otherwise ->
          Right
            <$> issue
              vault
              lifetimes
              current
              Grant
                { grantFamily = refreshFamily held
                , grantOwner = refreshClient held
                , grantActor = Nothing
                , grantSubject = Just (refreshSubject held)
                , grantScope = asked
                , grantResources = refreshResources held
                , grantDetails = noDetails
                , grantContext = Nothing
                , grantAuthenticatedAt = Nothing
                , grantRenewable = True
                , grantConfirmation = Nothing
                }
     where
      asked = fromMaybe (refreshScope held) (renewedScope request)
 where
  fingerprint = fingerprintOf (reveal (renewedToken request))
  revoke family = do
    tokens <- revokeFamily (vaultRefresh vault) family
    forM_ tokens (deleteToken (vaultTokens vault))
    pure (Left refused)

data Grant = Grant
  { grantFamily :: FamilyId
  , grantOwner :: ClientId
  , grantActor :: Maybe ClientId
  , grantSubject :: Maybe Subject
  , grantScope :: Scopes
  , grantResources :: [ResourceIndicator]
  , grantDetails :: AuthorizationDetails
  , grantContext :: Maybe Acr
  , grantAuthenticatedAt :: Maybe Instant
  , grantRenewable :: Bool
  , grantConfirmation :: Maybe Text
  }

grantDirectly
  :: (MonadClock m, MonadEntropy m)
  => Vault m
  -> Lifetimes
  -> Client
  -> DirectRequest
  -> m (Either OAuthError Issued)
grantDirectly vault lifetimes client request
  | isPublic client =
      pure (Left (describe "a public client may not" unauthorized))
  | not (asked `Scope.isSubsetOf` clientScopes client) =
      pure (Left (describe "scope exceeds the registration" wrongScope))
  | otherwise = do
      current <- now
      family <- FamilyId <$> freshSecret
      Right
        <$> issue
          vault
          lifetimes
          current
          Grant
            { grantFamily = family
            , grantOwner = clientIdentifier client
            , grantActor = Nothing
            , grantSubject = Nothing
            , grantScope = asked
            , grantResources = directResources request
            , grantDetails = noDetails
            , grantContext = Nothing
            , grantAuthenticatedAt = Nothing
            , grantRenewable = False
            , grantConfirmation = Nothing
            }
 where
  asked = fromMaybe (clientScopes client) (directScope request)
  unauthorized = oauthError UnauthorizedClient
  wrongScope = oauthError InvalidScope

issue
  :: (MonadEntropy m)
  => Vault m
  -> Lifetimes
  -> Instant
  -> Grant
  -> m Issued
issue vault lifetimes current grant = do
  identifier <- freshSecret
  minted <-
    mintAccess
      (vaultMinter vault)
      Claims
        { claimIssuer = vaultIssuer vault
        , claimSubject =
            fromMaybe (subjectOfClient (grantOwner grant)) (grantSubject grant)
        , claimAudience = grantResources grant
        , claimClient = grantOwner grant
        , claimActor = grantActor grant
        , claimScope = grantScope grant
        , claimIssuedAt = current
        , claimExpiry = expiresAt current (accessTokenTtl lifetimes)
        , claimIdentifier = Jti identifier
        , claimConfirmation = grantConfirmation grant
        , claimDetails = grantDetails grant
        , claimContext = grantContext grant
        , claimAuthenticatedAt = grantAuthenticatedAt grant
        }
  secret <- either (const freshSecret) pure minted
  let digest = fingerprintOf secret
  saveToken
    (vaultTokens vault)
    digest
    StoredToken
      { tokenClient = grantOwner grant
      , tokenActor = grantActor grant
      , tokenSubject = grantSubject grant
      , tokenScope = grantScope grant
      , tokenResources = grantResources grant
      , tokenDetails = grantDetails grant
      , tokenContext = grantContext grant
      , tokenAuthenticatedAt = grantAuthenticatedAt grant
      , tokenConfirmation = grantConfirmation grant
      , tokenExpiry = expiresAt current (accessTokenTtl lifetimes)
      }
  attachAccess (vaultRefresh vault) (grantFamily grant) digest
  successor <- case (grantRenewable grant, grantSubject grant) of
    (True, Just subject) -> do
      renewal <- freshSecret
      saveRefresh
        (vaultRefresh vault)
        (fingerprintOf renewal)
        StoredRefresh
          { refreshClient = grantOwner grant
          , refreshSubject = subject
          , refreshScope = grantScope grant
          , refreshResources = grantResources grant
          , refreshFamily = grantFamily grant
          , refreshExpiry = expiresAt current (refreshTokenTtl lifetimes)
          }
      pure (Just (RefreshToken renewal))
    _ -> pure Nothing
  pure
    Issued
      { issuedAccessToken = AccessToken secret
      , issuedRefreshToken = successor
      , issuedKind = Nothing
      , issuedBinding = grantConfirmation grant
      , issuedExpiresIn = accessTokenTtl lifetimes
      , issuedScope = grantScope grant
      }

unbound :: OAuthError
unbound = describe "resource is not bound" (oauthError InvalidTarget)

subjectOfClient :: ClientId -> Subject
subjectOfClient (ClientId name) = Subject name
