module Hx.OAuth2.Core.Types (
  ClientId (..),
  Subject (..),
  Issuer (..),
  Audience (..),
  Scope (..),
  ResourceIndicator (..),
  RedirectUri (..),
  StateValue (..),
  Nonce (..),
  Jti (..),
  KeyId (..),
  UserCode (..),
  Acr (..),
  Fingerprint (..),
  FamilyId (..),
  Sensitive (..),
  ClientSecret (..),
  AuthorizationCode (..),
  AccessToken (..),
  RefreshToken (..),
  DeviceCode (..),
  CodeVerifier (..),
  CodeChallenge (..),
) where

import Data.ByteString (ByteString)
import Data.String (IsString)
import Data.Text (Text)

newtype ClientId = ClientId Text
  deriving stock (Show)
  deriving newtype (Eq, Ord, IsString)

newtype Subject = Subject Text
  deriving stock (Show)
  deriving newtype (Eq, Ord, IsString)

newtype Issuer = Issuer Text
  deriving stock (Show)
  deriving newtype (Eq, Ord, IsString)

newtype Audience = Audience Text
  deriving stock (Show)
  deriving newtype (Eq, Ord, IsString)

newtype Scope = Scope Text
  deriving stock (Show)
  deriving newtype (Eq, Ord, IsString)

newtype ResourceIndicator = ResourceIndicator Text
  deriving stock (Show)
  deriving newtype (Eq, Ord, IsString)

newtype RedirectUri = RedirectUri Text
  deriving stock (Show)
  deriving newtype (Eq, Ord, IsString)

newtype StateValue = StateValue Text
  deriving stock (Show)
  deriving newtype (Eq, Ord, IsString)

newtype Nonce = Nonce Text
  deriving stock (Show)
  deriving newtype (Eq, Ord, IsString)

newtype Jti = Jti Text
  deriving stock (Show)
  deriving newtype (Eq, Ord, IsString)

newtype KeyId = KeyId Text
  deriving stock (Show)
  deriving newtype (Eq, Ord, IsString)

newtype UserCode = UserCode Text
  deriving stock (Show)
  deriving newtype (Eq, Ord, IsString)

newtype FamilyId = FamilyId Text
  deriving stock (Show)
  deriving newtype (Eq, Ord, IsString)

newtype Fingerprint = Fingerprint ByteString
  deriving newtype (Eq, Ord)

instance Show Fingerprint where
  show _ = "Fingerprint <opaque>"

class Sensitive a where
  reveal :: a -> Text

newtype ClientSecret = ClientSecret Text

newtype AuthorizationCode = AuthorizationCode Text

newtype AccessToken = AccessToken Text

newtype RefreshToken = RefreshToken Text

newtype DeviceCode = DeviceCode Text

newtype CodeVerifier = CodeVerifier Text

newtype CodeChallenge = CodeChallenge Text
  deriving stock (Show)
  deriving newtype (Eq, Ord, IsString)

instance Sensitive ClientSecret where
  reveal (ClientSecret t) = t

instance Sensitive AuthorizationCode where
  reveal (AuthorizationCode t) = t

instance Sensitive AccessToken where
  reveal (AccessToken t) = t

instance Sensitive RefreshToken where
  reveal (RefreshToken t) = t

instance Sensitive DeviceCode where
  reveal (DeviceCode t) = t

instance Sensitive CodeVerifier where
  reveal (CodeVerifier t) = t

instance Show ClientSecret where
  show _ = "ClientSecret <redacted>"

instance Show AuthorizationCode where
  show _ = "AuthorizationCode <redacted>"

instance Show AccessToken where
  show _ = "AccessToken <redacted>"

instance Show RefreshToken where
  show _ = "RefreshToken <redacted>"

instance Show DeviceCode where
  show _ = "DeviceCode <redacted>"

instance Show CodeVerifier where
  show _ = "CodeVerifier <redacted>"

newtype Acr = Acr Text
  deriving stock (Show)
  deriving newtype (Eq, Ord, IsString)
