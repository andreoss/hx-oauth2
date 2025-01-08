module Hx.OAuth2.Server.Fixture (
  confidential,
  codeOnly,
  publicClient,
  secret,
  verifier,
  challenge,
  authorizationRequest,
  exchangeRequest,
  redirectOf,
  agreeable,
  testIssuer,
  vaultOf,
) where

import Data.Either (fromRight)
import Data.Text (Text)
import Hx.OAuth2.Core.Client (
  AuthMethod (..),
  Client (..),
  GrantType (..),
 )
import Hx.OAuth2.Core.Detail (noDetails)
import Hx.OAuth2.Core.Entropy (MonadEntropy)
import Hx.OAuth2.Core.Redirect (ValidRedirect, parseRedirect)
import Hx.OAuth2.Core.Request (
  AuthorizationCodeRequest (..),
  AuthorizationRequest (..),
  ChallengeMethod (..),
  ResponseType (..),
 )
import Hx.OAuth2.Core.Scope qualified as Scope
import Hx.OAuth2.Core.Types (
  AuthorizationCode (..),
  ClientId (..),
  ClientSecret (..),
  CodeChallenge (..),
  CodeVerifier (..),
  Issuer (..),
  RedirectUri (..),
  StateValue (..),
 )
import Hx.OAuth2.Jose.Digest (challengeOf, hashSecret)
import Hx.OAuth2.Server.Consent (Consent, permissive)
import Hx.OAuth2.Server.Mint (opaque)
import Hx.OAuth2.Server.Token (Vault (..))
import Hx.OAuth2.Store.Ports (CodeStore, RefreshStore, TokenStore)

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
    , clientLifetimes = Nothing
    , clientKeys = []
    , clientSharedSecret = Nothing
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
    , clientLifetimes = Nothing
    , clientKeys = []
    , clientSharedSecret = Nothing
    }

authorizationRequest :: ClientId -> Text -> AuthorizationRequest
authorizationRequest cid scope =
  AuthorizationRequest
    { requestedResponseType = CodeResponse
    , requestedClient = cid
    , requestedRedirect = Just (redirectOf "https://client.example/cb")
    , requestedScope = fromRight Scope.empty (Scope.parseScopes scope)
    , requestedState = Just (StateValue "xyz")
    , requestedChallenge = challenge
    , requestedChallengeMethod = S256
    , requestedResources = []
    , requestedDetails = noDetails
    , requestedAcrValues = []
    , requestedMaxAge = Nothing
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

testIssuer :: Issuer
testIssuer = Issuer "https://issuer.example"

vaultOf
  :: (MonadEntropy m)
  => CodeStore m
  -> TokenStore m
  -> RefreshStore m
  -> Vault m
vaultOf codes tokens refresh = Vault codes tokens refresh opaque testIssuer
