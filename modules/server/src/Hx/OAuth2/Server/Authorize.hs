module Hx.OAuth2.Server.Authorize (
  Granted (..),
  Refusal (..),
  authorize,
) where

import Data.Text qualified as T
import Hx.OAuth2.Core.Client (
  Client (..),
  GrantType (..),
  allowsGrant,
 )
import Hx.OAuth2.Core.Entropy (MonadEntropy)
import Hx.OAuth2.Core.Error (
  ErrorCode (..),
  OAuthError,
  describe,
  oauthError,
 )
import Hx.OAuth2.Core.Redirect (
  ValidRedirect,
  redirectValue,
  selectRedirect,
 )
import Hx.OAuth2.Core.Request (AuthorizationRequest (..))
import Hx.OAuth2.Core.Scope qualified as Scope
import Hx.OAuth2.Core.Time (
  Lifetimes (..),
  MonadClock (..),
  expiresAt,
 )
import Hx.OAuth2.Core.Types (
  AuthorizationCode (..),
  StateValue,
 )
import Hx.OAuth2.Server.Consent (Consent (..), Decision (..))
import Hx.OAuth2.Server.Issue (fingerprintOf, freshSecret)
import Hx.OAuth2.Store.Ports (
  ClientStore (..),
  CodeStore (..),
  StoredCode (..),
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
  -> Consent m
  -> Lifetimes
  -> m Bool
  -> AuthorizationRequest
  -> m (Either Refusal Granted)
authorize clients codes consent lifetimes claim request = do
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

  askedOf client =
    if Scope.isEmpty (requestedScope request)
      then clientScopes client
      else requestedScope request

  grant client redirect
    | not (allowsGrant AuthorizationCodeGrantType client) =
        refuse redirect UnauthorizedClient "grant not registered"
    | not (Scope.isSubsetOf (askedOf client) (clientScopes client)) =
        refuse redirect InvalidScope "scope exceeds the registration"
    | otherwise = do
        present <- presentSubject consent
        case present of
          Nothing -> refuse redirect AccessDenied "no end user"
          Just subject -> do
            claimed <- claim
            if claimed
              then decide client redirect subject
              else pure (Left (Direct (fault InvalidRequest "unknown request")))

  decide client redirect subject = do
    decided <- decisionOf consent subject client (askedOf client)
    case decided of
      Refused -> refuse redirect AccessDenied "the end user refused"
      Agreed agreed context at ->
        if satisfied context
          then bind client redirect subject agreed context at
          else
            refuse
              redirect
              AccessDenied
              "the authentication asked for was not reached"

  satisfied context = case (requestedAcrValues request, context) of
    ([], _) -> True
    (_, Nothing) -> False
    (wanted, Just reached) -> reached `elem` wanted

  bind client redirect subject agreed context at = do
    current <- now
    secret <- freshSecret
    saveCode
      codes
      (fingerprintOf secret)
      StoredCode
        { codeClient = clientIdentifier client
        , codeSubject = subject
        , codeRedirect = fmap redirectValue requested
        , codeScope = agreed
        , codeChallenge = requestedChallenge request
        , codeResources = requestedResources request
        , codeDetails = requestedDetails request
        , codeContext = context
        , codeAuthenticatedAt = at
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
