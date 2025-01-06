module Hx.OAuth2.Client.Request (
  Registration (..),
  AuthStyle (..),
  authorizationUrl,
  exchangeFields,
  renewalFields,
  directFields,
  deviceFields,
  devicePollFields,
  credentialsHeader,
  bodyCredentials,
  verifierOf,
  acceptReturn,
) where

import Data.ByteString (ByteString)
import Data.Maybe (isNothing)
import Data.Text (Text)
import Data.Text.Encoding qualified as TE
import Hx.OAuth2.Client.Endpoints (Endpoints (..))
import Hx.OAuth2.Core.Redirect (appendQuery, parseRedirect)
import Hx.OAuth2.Core.Scope (Scopes)
import Hx.OAuth2.Core.Scope qualified as Scope
import Hx.OAuth2.Core.Types (
  AuthorizationCode (..),
  ClientId (..),
  ClientSecret (..),
  CodeChallenge (..),
  CodeVerifier (..),
  DeviceCode,
  Issuer (..),
  RefreshToken,
  ResourceIndicator (..),
  Sensitive (..),
  StateValue (..),
 )
import Hx.OAuth2.Jose.Base64 (encodeBase64, encodeBase64Url)
import Hx.OAuth2.Jose.Digest (challengeOf)

data AuthStyle
  = InHeader
  | InBody
  | NoCredentials
  deriving stock (Eq, Show)

data Registration = Registration
  { registeredClient :: ClientId
  , registeredSecret :: Maybe ClientSecret
  , registeredRedirect :: Maybe Text
  , registeredScopes :: Scopes
  , registeredStyle :: AuthStyle
  , registeredResources :: [ResourceIndicator]
  }

verifierOf :: ByteString -> CodeVerifier
verifierOf = CodeVerifier . encodeBase64Url

authorizationUrl
  :: Registration
  -> Endpoints
  -> CodeVerifier
  -> StateValue
  -> Either Text Text
authorizationUrl registration endpoints verifier (StateValue state) = do
  target <- parsed (endpointAuthorization endpoints)
  pure (appendQuery target parameters)
 where
  parsed raw = case parseRedirect raw of
    Left _ -> Left "the authorization endpoint is not usable"
    Right value -> Right value
  challenge = case challengeOf verifier of CodeChallenge c -> c
  parameters =
    [ ("response_type", "code")
    , ("client_id", named (registeredClient registration))
    , ("state", state)
    , ("code_challenge", challenge)
    , ("code_challenge_method", "S256")
    ]
      <> maybe [] (\r -> [("redirect_uri", r)]) (registeredRedirect registration)
      <> [ ("scope", Scope.renderScopes (registeredScopes registration))
         | not (Scope.isEmpty (registeredScopes registration))
         ]
      <> [ ("resource", r)
         | ResourceIndicator r <- registeredResources registration
         ]
  named (ClientId c) = c

exchangeFields
  :: Registration -> AuthorizationCode -> CodeVerifier -> [(Text, Text)]
exchangeFields registration code verifier =
  [ ("grant_type", "authorization_code")
  , ("code", reveal code)
  , ("code_verifier", reveal verifier)
  ]
    <> maybe [] (\r -> [("redirect_uri", r)]) (registeredRedirect registration)
    <> bodyCredentials registration

renewalFields :: Registration -> RefreshToken -> [(Text, Text)]
renewalFields registration token =
  [("grant_type", "refresh_token"), ("refresh_token", reveal token)]
    <> bodyCredentials registration

directFields :: Registration -> [(Text, Text)]
directFields registration =
  [("grant_type", "client_credentials")]
    <> scopeField registration
    <> bodyCredentials registration

deviceFields :: Registration -> [(Text, Text)]
deviceFields registration =
  scopeField registration <> bodyCredentials registration

devicePollFields :: Registration -> DeviceCode -> [(Text, Text)]
devicePollFields registration code =
  [ ("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
  , ("device_code", reveal code)
  ]
    <> bodyCredentials registration

scopeField :: Registration -> [(Text, Text)]
scopeField registration =
  [ ("scope", Scope.renderScopes (registeredScopes registration))
  | not (Scope.isEmpty (registeredScopes registration))
  ]

bodyCredentials :: Registration -> [(Text, Text)]
bodyCredentials registration = case registeredStyle registration of
  InHeader -> []
  InBody ->
    ("client_id", named (registeredClient registration))
      : maybe [] (\s -> [("client_secret", reveal s)]) (registeredSecret registration)
  NoCredentials -> [("client_id", named (registeredClient registration))]
 where
  named (ClientId c) = c

credentialsHeader :: Registration -> Maybe Text
credentialsHeader registration = case registeredStyle registration of
  InHeader -> case registeredSecret registration of
    Nothing -> Nothing
    Just secret ->
      Just
        ( "Basic "
            <> encodeBase64
              (TE.encodeUtf8 (named (registeredClient registration) <> ":" <> reveal secret))
        )
  _ -> Nothing
 where
  named (ClientId c) = c

acceptReturn
  :: Endpoints
  -> StateValue
  -> [(Text, Text)]
  -> Either Text AuthorizationCode
acceptReturn endpoints (StateValue expected) given = do
  ensure "the answer carries a refusal" (isNothing (lookup "error" given))
  ensure "the state does not match" (lookup "state" given == Just expected)
  case lookup "iss" given of
    Nothing -> pure ()
    Just name ->
      ensure "the answer names another server" (Issuer name == issuer)
  case lookup "code" given of
    Nothing -> Left "the answer carries no code"
    Just code -> Right (AuthorizationCode code)
 where
  issuer = endpointIssuer endpoints
  ensure reason holds = if holds then Right () else Left reason
