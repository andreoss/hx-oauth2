module Hx.OAuth2.Server.Token
  ( Vault (..)
  , Issued (..)
  , exchange
  , renew
  ) where

import Control.Monad (forM_)
import Hx.OAuth2.Core.Client
  ( Client (..)
  , GrantType (..)
  , allowsGrant
  )
import Hx.OAuth2.Core.Entropy (MonadEntropy)
import Hx.OAuth2.Core.Error
  ( ErrorCode (..)
  , OAuthError
  , describe
  , oauthError
  )
import Hx.OAuth2.Core.Request
  ( AuthorizationCodeRequest (..)
  , RefreshRequest (..)
  )
import Hx.OAuth2.Core.Scope (Scopes)
import qualified Hx.OAuth2.Core.Scope as Scope
import Hx.OAuth2.Core.Time
  ( Instant
  , Lifetimes (..)
  , MonadClock (..)
  , Seconds
  , expiresAt
  )
import Hx.OAuth2.Core.Types
  ( AccessToken (..)
  , ClientId
  , FamilyId (..)
  , RefreshToken (..)
  , ResourceIndicator
  , Sensitive (..)
  , Subject
  )
import Hx.OAuth2.Jose.Digest (challengeOf)
import Hx.OAuth2.Server.Issue (fingerprintOf, freshSecret)
import Hx.OAuth2.Store.Ports
  ( CodeOutcome (..)
  , CodeStore (..)
  , RefreshOutcome (..)
  , RefreshStore (..)
  , StoredCode (..)
  , StoredRefresh (..)
  , StoredToken (..)
  , TokenStore (..)
  )

data Vault m = Vault
  { vaultCodes :: CodeStore m
  , vaultTokens :: TokenStore m
  , vaultRefresh :: RefreshStore m
  }

data Issued = Issued
  { issuedAccessToken :: AccessToken
  , issuedRefreshToken :: Maybe RefreshToken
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
  -> AuthorizationCodeRequest
  -> m (Either OAuthError Issued)
exchange vault lifetimes client request = do
  current <- now
  outcome <- consumeCode (vaultCodes vault) fingerprint current
  case outcome of
    CodeUnknown -> pure (Left refused)
    CodeExpired -> pure (Left refused)
    CodeReplayed issued -> do
      forM_ issued (deleteToken (vaultTokens vault))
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
              client
              current
              family
              (codeClient code)
              (codeSubject code)
              (codeScope code)
              (codeResources code)
          recordIssued
            (vaultCodes vault)
            fingerprint
            (fingerprintOf (reveal (issuedAccessToken issued)))
          pure (Right issued)
 where
  fingerprint = fingerprintOf (reveal (exchangedCode request))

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
              client
              current
              (refreshFamily held)
              (refreshClient held)
              (refreshSubject held)
              asked
              (refreshResources held)
     where
      asked = maybe (refreshScope held) id (renewedScope request)
 where
  fingerprint = fingerprintOf (reveal (renewedToken request))
  revoke family = do
    tokens <- revokeFamily (vaultRefresh vault) family
    forM_ tokens (deleteToken (vaultTokens vault))
    pure (Left refused)

issue
  :: (MonadEntropy m)
  => Vault m
  -> Lifetimes
  -> Client
  -> Instant
  -> FamilyId
  -> ClientId
  -> Subject
  -> Scopes
  -> [ResourceIndicator]
  -> m Issued
issue vault lifetimes client current family owner subject scope resources = do
  secret <- freshSecret
  let digest = fingerprintOf secret
  saveToken
    (vaultTokens vault)
    digest
    StoredToken
      { tokenClient = owner
      , tokenSubject = Just subject
      , tokenScope = scope
      , tokenResources = resources
      , tokenExpiry = expiresAt current (accessTokenTtl lifetimes)
      }
  attachAccess (vaultRefresh vault) family digest
  successor <-
    if allowsGrant RefreshTokenGrantType client
      then do
        renewal <- freshSecret
        saveRefresh
          (vaultRefresh vault)
          (fingerprintOf renewal)
          StoredRefresh
            { refreshClient = owner
            , refreshSubject = subject
            , refreshScope = scope
            , refreshResources = resources
            , refreshFamily = family
            , refreshExpiry = expiresAt current (refreshTokenTtl lifetimes)
            }
        pure (Just (RefreshToken renewal))
      else pure Nothing
  pure
    Issued
      { issuedAccessToken = AccessToken secret
      , issuedRefreshToken = successor
      , issuedExpiresIn = accessTokenTtl lifetimes
      , issuedScope = scope
      }

unbound :: OAuthError
unbound = describe "resource is not bound" (oauthError InvalidTarget)
