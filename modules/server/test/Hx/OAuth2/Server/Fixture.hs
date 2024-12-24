module Hx.OAuth2.Server.Fixture
  ( confidential
  , codeOnly
  , publicClient
  , secret
  , verifier
  , challenge
  , authorizationRequest
  , exchangeRequest
  , redirectOf
  , agreeable
  ) where

import Data.Text (Text)
import Hx.OAuth2.Core.Client
  ( AuthMethod (..)
  , Client (..)
  , GrantType (..)
  )
import Hx.OAuth2.Core.Redirect (ValidRedirect, parseRedirect)
import Hx.OAuth2.Core.Request
  ( AuthorizationCodeRequest (..)
  , AuthorizationRequest (..)
  , ChallengeMethod (..)
  , ResponseType (..)
  )
import qualified Hx.OAuth2.Core.Scope as Scope
import Hx.OAuth2.Core.Types
  ( AuthorizationCode (..)
  , ClientId (..)
  , ClientSecret (..)
  , CodeChallenge (..)
  , CodeVerifier (..)
  , RedirectUri (..)
  , StateValue (..)
  )
import Hx.OAuth2.Jose.Digest (challengeOf, hashSecret)
import Hx.OAuth2.Server.Consent (Consent, permissive)

verifier :: CodeVerifier
verifier = CodeVerifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

challenge :: CodeChallenge
challenge = challengeOf verifier

secret :: ClientSecret
secret = ClientSecret "s3cret"

redirectOf :: Text -> ValidRedirect
redirectOf raw = case parseRedirect raw of
  Right r -> r
  Left _ -> redirectOf "https://client.example/cb"

confidential :: Client
confidential =
  Client
    { clientIdentifier = ClientId "web"
    , clientSecretHash = Just (hashSecret secret)
    , clientRedirects = [redirectOf "https://client.example/cb"]
    , clientGrants = [AuthorizationCodeGrantType, RefreshTokenGrantType]
    , clientScopes = Scope.fromList ["read", "write"]
    , clientAuthMethod = ClientSecretBasic
    }

codeOnly :: Client
codeOnly =
  confidential
    { clientIdentifier = ClientId "once"
    , clientGrants = [AuthorizationCodeGrantType]
    }

publicClient :: Client
publicClient =
  Client
    { clientIdentifier = ClientId "app"
    , clientSecretHash = Nothing
    , clientRedirects = [redirectOf "com.example.app:/cb"]
    , clientGrants = [AuthorizationCodeGrantType]
    , clientScopes = Scope.fromList ["read"]
    , clientAuthMethod = NoAuthentication
    }

authorizationRequest :: ClientId -> Text -> AuthorizationRequest
authorizationRequest cid scope =
  AuthorizationRequest
    { requestedResponseType = CodeResponse
    , requestedClient = cid
    , requestedRedirect = Just (redirectOf "https://client.example/cb")
    , requestedScope = either (const Scope.empty) id (Scope.parseScopes scope)
    , requestedState = Just (StateValue "xyz")
    , requestedChallenge = challenge
    , requestedChallengeMethod = S256
    , requestedResources = []
    }

exchangeRequest :: AuthorizationCode -> AuthorizationCodeRequest
exchangeRequest code =
  AuthorizationCodeRequest
    { exchangedCode = code
    , exchangedRedirect = Just (RedirectUri "https://client.example/cb")
    , exchangedVerifier = verifier
    , exchangedClient = Just (ClientId "web")
    , exchangedResources = []
    }

agreeable :: (Applicative m) => Consent m
agreeable = permissive (pure (Just "alice"))
