module Hx.OAuth2.Core.Client (
  GrantType (..),
  grantTypeText,
  grantTypeFromText,
  AuthMethod (..),
  authMethodText,
  authMethodFromText,
  SecretHash (..),
  Client (..),
  isPublic,
  allowsGrant,
  lifetimesFor,
) where

import Data.Aeson (Value)
import Data.ByteString (ByteString)
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Hx.OAuth2.Core.Redirect (ValidRedirect)
import Hx.OAuth2.Core.Scope (Scopes)
import Hx.OAuth2.Core.Time (Lifetimes)
import Hx.OAuth2.Core.Types (ClientId, ClientSecret)

data GrantType
  = AuthorizationCodeGrantType
  | RefreshTokenGrantType
  | ClientCredentialsGrantType
  | DeviceCodeGrantType
  | TokenExchangeGrantType
  deriving stock (Eq, Ord, Show, Enum, Bounded)

grantTypeText :: GrantType -> Text
grantTypeText = \case
  AuthorizationCodeGrantType -> "authorization_code"
  RefreshTokenGrantType -> "refresh_token"
  ClientCredentialsGrantType -> "client_credentials"
  DeviceCodeGrantType -> "urn:ietf:params:oauth:grant-type:device_code"
  TokenExchangeGrantType -> "urn:ietf:params:oauth:grant-type:token-exchange"

grantTypeFromText :: Text -> Maybe GrantType
grantTypeFromText t =
  lookup t [(grantTypeText g, g) | g <- [minBound .. maxBound]]

data AuthMethod
  = ClientSecretBasic
  | ClientSecretPost
  | PrivateKeyJwt
  | ClientSecretJwt
  | NoAuthentication
  deriving stock (Eq, Ord, Show, Enum, Bounded)

authMethodText :: AuthMethod -> Text
authMethodText = \case
  ClientSecretBasic -> "client_secret_basic"
  ClientSecretPost -> "client_secret_post"
  PrivateKeyJwt -> "private_key_jwt"
  ClientSecretJwt -> "client_secret_jwt"
  NoAuthentication -> "none"

authMethodFromText :: Text -> Maybe AuthMethod
authMethodFromText t =
  lookup t [(authMethodText m, m) | m <- [minBound .. maxBound]]

newtype SecretHash = SecretHash ByteString

instance Show SecretHash where
  show _ = "SecretHash <redacted>"

data Client = Client
  { clientIdentifier :: ClientId
  , clientSecretHash :: Maybe SecretHash
  , clientRedirects :: [ValidRedirect]
  , clientGrants :: [GrantType]
  , clientScopes :: Scopes
  , clientAuthMethod :: AuthMethod
  , clientLifetimes :: Maybe Lifetimes
  , clientKeys :: [Value]
  , clientSharedSecret :: Maybe ClientSecret
  }
  deriving stock (Show)

isPublic :: Client -> Bool
isPublic c = clientAuthMethod c == NoAuthentication

allowsGrant :: GrantType -> Client -> Bool
allowsGrant g c = g `elem` clientGrants c

lifetimesFor :: Lifetimes -> Client -> Lifetimes
lifetimesFor fallback client = fromMaybe fallback (clientLifetimes client)
