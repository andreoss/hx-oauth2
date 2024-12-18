module Hx.OAuth2.Server.Token
  ( Issued (..)
  , exchange
  ) where

import Control.Monad (forM_)
import Hx.OAuth2.Core.Client (Client (..))
import Hx.OAuth2.Core.Entropy (MonadEntropy)
import Hx.OAuth2.Core.Error
  ( ErrorCode (..)
  , OAuthError
  , describe
  , oauthError
  )
import Hx.OAuth2.Core.Request (AuthorizationCodeRequest (..))
import Hx.OAuth2.Core.Scope (Scopes)
import Hx.OAuth2.Core.Time
  ( Lifetimes (..)
  , MonadClock (..)
  , Seconds
  , expiresAt
  )
import Hx.OAuth2.Core.Types
  ( AccessToken (..)
  , Sensitive (..)
  )
import Hx.OAuth2.Jose.Digest (challengeOf)
import Hx.OAuth2.Server.Issue (fingerprintOf, freshSecret)
import Hx.OAuth2.Store.Ports
  ( CodeOutcome (..)
  , CodeStore (..)
  , StoredCode (..)
  , StoredToken (..)
  , TokenStore (..)
  )

data Issued = Issued
  { issuedAccessToken :: AccessToken
  , issuedExpiresIn :: Seconds
  , issuedScope :: Scopes
  }
  deriving stock (Show)

refused :: OAuthError
refused = describe "the grant is not usable" (oauthError InvalidGrant)

exchange
  :: (MonadClock m, MonadEntropy m)
  => CodeStore m
  -> TokenStore m
  -> Lifetimes
  -> Client
  -> AuthorizationCodeRequest
  -> m (Either OAuthError Issued)
exchange codes tokens lifetimes client request = do
  current <- now
  outcome <- consumeCode codes fingerprint current
  case outcome of
    CodeUnknown -> pure (Left refused)
    CodeExpired -> pure (Left refused)
    CodeReplayed issued -> do
      forM_ issued (deleteToken tokens)
      pure (Left refused)
    CodeFresh code
      | codeClient code /= clientIdentifier client -> pure (Left refused)
      | codeRedirect code /= exchangedRedirect request -> pure (Left refused)
      | challengeOf (exchangedVerifier request) /= codeChallenge code ->
          pure (Left refused)
      | not (null (exchangedResources request))
      , exchangedResources request /= codeResources code ->
          pure (Left (describe "resource is not bound" (oauthError InvalidTarget)))
      | otherwise -> Right <$> issue current code
 where
  fingerprint = fingerprintOf (reveal (exchangedCode request))

  issue current code = do
    secret <- freshSecret
    let digest = fingerprintOf secret
    saveToken
      tokens
      digest
      StoredToken
        { tokenClient = codeClient code
        , tokenSubject = Just (codeSubject code)
        , tokenScope = codeScope code
        , tokenResources = codeResources code
        , tokenExpiry = expiresAt current (accessTokenTtl lifetimes)
        }
    recordIssued codes fingerprint digest
    pure
      Issued
        { issuedAccessToken = AccessToken secret
        , issuedExpiresIn = accessTokenTtl lifetimes
        , issuedScope = codeScope code
        }
