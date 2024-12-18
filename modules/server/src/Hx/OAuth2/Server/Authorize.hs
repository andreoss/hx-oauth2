module Hx.OAuth2.Server.Authorize
  ( Granted (..)
  , Refusal (..)
  , authorize
  ) where

import qualified Data.Text as T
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
import Hx.OAuth2.Core.Redirect
  ( ValidRedirect
  , redirectValue
  , selectRedirect
  )
import Hx.OAuth2.Core.Request (AuthorizationRequest (..))
import qualified Hx.OAuth2.Core.Scope as Scope
import Hx.OAuth2.Core.Time
  ( Lifetimes (..)
  , MonadClock (..)
  , expiresAt
  )
import Hx.OAuth2.Core.Types
  ( AuthorizationCode (..)
  , StateValue
  , Subject
  )
import Hx.OAuth2.Server.Issue (fingerprintOf, freshSecret)
import Hx.OAuth2.Store.Ports
  ( ClientStore (..)
  , CodeStore (..)
  , StoredCode (..)
  )

data Granted = Granted
  { grantedCode :: AuthorizationCode
  , grantedRedirect :: ValidRedirect
  , grantedState :: Maybe StateValue
  }
  deriving stock (Show)

data Refusal
  = Direct OAuthError
  | ViaRedirect ValidRedirect (Maybe StateValue) OAuthError
  deriving stock (Eq, Show)

authorize
  :: (MonadClock m, MonadEntropy m)
  => ClientStore m
  -> CodeStore m
  -> Lifetimes
  -> Subject
  -> AuthorizationRequest
  -> m (Either Refusal Granted)
authorize clients codes lifetimes subject request = do
  found <- findClient clients (requestedClient request)
  case found of
    Nothing -> pure (Left (Direct (fault InvalidClient "unknown client")))
    Just client -> case selectRedirect (clientRedirects client) requested of
      Left e ->
        pure (Left (Direct (fault InvalidRequest (T.pack (show e)))))
      Right redirect -> grant client redirect
 where
  requested = requestedRedirect request
  state = requestedState request
  fault code detail = describe detail (oauthError code)
  refuse redirect code detail =
    pure (Left (ViaRedirect redirect state (fault code detail)))

  grant client redirect
    | not (allowsGrant AuthorizationCodeGrantType client) =
        refuse redirect UnauthorizedClient "grant not registered"
    | not (Scope.isSubsetOf asked (clientScopes client)) =
        refuse redirect InvalidScope "scope exceeds the registration"
    | otherwise = do
        current <- now
        secret <- freshSecret
        saveCode
          codes
          (fingerprintOf secret)
          StoredCode
            { codeClient = requestedClient request
            , codeSubject = subject
            , codeRedirect = fmap redirectValue requested
            , codeScope = asked
            , codeChallenge = requestedChallenge request
            , codeResources = requestedResources request
            , codeExpiry = expiresAt current (authorizationCodeTtl lifetimes)
            }
        pure
          ( Right
              Granted
                { grantedCode = AuthorizationCode secret
                , grantedRedirect = redirect
                , grantedState = state
                }
          )
   where
    asked =
      if Scope.isEmpty (requestedScope request)
        then clientScopes client
        else requestedScope request
