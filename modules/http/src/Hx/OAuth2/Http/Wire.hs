module Hx.OAuth2.Http.Wire (
  TokenResponse (..),
  ErrorResponse (..),
  IntrospectionResponse (..),
  Metadata (..),
  DeviceResponse (..),
  RegistrationResponse (..),
  PushedResponse (..),
  HealthResponse (..),
  ResourceMetadata (..),
  errorResponseOf,
) where

import Data.Aeson (
  FromJSON (..),
  Object,
  ToJSON (..),
  Value (..),
  object,
  withObject,
  (.!=),
  (.:),
  (.:?),
  (.=),
 )
import Data.Aeson.Key (Key, fromText)
import Data.Aeson.KeyMap qualified as KeyMap
import Data.Aeson.Types (Pair, Parser)
import Data.Maybe (catMaybes, fromMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Hx.OAuth2.Core.Error (OAuthError (..), errorCodeText)
import Hx.OAuth2.Core.Types (StateValue (..))
import Text.Read (readMaybe)

data TokenResponse = TokenResponse
  { responseAccessToken :: Text
  , responseTokenType :: Text
  , responseExpiresIn :: Int
  , responseRefreshToken :: Maybe Text
  , responseIssuedTokenType :: Maybe Text
  , responseScope :: Maybe Text
  }
  deriving stock (Eq, Show)

instance ToJSON TokenResponse where
  toJSON r =
    object $
      [ "access_token" .= responseAccessToken r
      , "token_type" .= responseTokenType r
      , "expires_in" .= responseExpiresIn r
      ]
        <> optional' "refresh_token" (responseRefreshToken r)
        <> optional' "issued_token_type" (responseIssuedTokenType r)
        <> optional' "scope" (responseScope r)

instance FromJSON TokenResponse where
  parseJSON = withObject "TokenResponse" $ \o ->
    TokenResponse
      <$> o .: "access_token"
      <*> o .: "token_type"
      <*> (fromMaybe 0 <$> lenientNumber o "expires_in")
      <*> o .:? "refresh_token"
      <*> o .:? "issued_token_type"
      <*> o .:? "scope"

data ErrorResponse = ErrorResponse
  { responseError :: Text
  , responseErrorDescription :: Maybe Text
  , responseErrorUri :: Maybe Text
  , responseState :: Maybe Text
  }
  deriving stock (Eq, Show)

instance ToJSON ErrorResponse where
  toJSON r =
    object $
      ["error" .= responseError r]
        <> optional' "error_description" (responseErrorDescription r)
        <> optional' "error_uri" (responseErrorUri r)
        <> optional' "state" (responseState r)

instance FromJSON ErrorResponse where
  parseJSON = withObject "ErrorResponse" $ \o ->
    ErrorResponse
      <$> o .: "error"
      <*> o .:? "error_description"
      <*> o .:? "error_uri"
      <*> o .:? "state"

optional' :: (ToJSON a) => Text -> Maybe a -> [Pair]
optional' name value = catMaybes [fmap (fromText name .=) value]

listed :: (ToJSON a) => Text -> [a] -> [Pair]
listed name values = optional' name (if null values then Nothing else Just values)

errorResponseOf :: OAuthError -> ErrorResponse
errorResponseOf e =
  ErrorResponse
    { responseError = errorCodeText (errorCode e)
    , responseErrorDescription = errorDescription e
    , responseErrorUri = errorUri e
    , responseState = fmap (\(StateValue s) -> s) (errorState e)
    }

data IntrospectionResponse = IntrospectionResponse
  { introspectedActive :: Bool
  , introspectedScope :: Maybe Text
  , introspectedClient :: Maybe Text
  , introspectedSubject :: Maybe Text
  , introspectedExpiry :: Maybe Int
  , introspectedTokenType :: Maybe Text
  , introspectedIssuer :: Maybe Text
  , introspectedAudience :: [Text]
  , introspectedDetails :: Maybe Value
  }
  deriving stock (Eq, Show)

instance ToJSON IntrospectionResponse where
  toJSON r =
    object $
      ["active" .= introspectedActive r]
        <> optional' "scope" (introspectedScope r)
        <> optional' "client_id" (introspectedClient r)
        <> optional' "sub" (introspectedSubject r)
        <> optional' "exp" (introspectedExpiry r)
        <> optional' "token_type" (introspectedTokenType r)
        <> optional' "iss" (introspectedIssuer r)
        <> [ "aud" .= introspectedAudience r
           | not (null (introspectedAudience r))
           ]
        <> optional' "authorization_details" (introspectedDetails r)

instance FromJSON IntrospectionResponse where
  parseJSON = withObject "IntrospectionResponse" $ \o ->
    IntrospectionResponse
      <$> lenientFlag o "active"
      <*> o .:? "scope"
      <*> o .:? "client_id"
      <*> o .:? "sub"
      <*> lenientNumber o "exp"
      <*> o .:? "token_type"
      <*> o .:? "iss"
      <*> (fromMaybe [] <$> o .:? "aud")
      <*> o .:? "authorization_details"

data Metadata = Metadata
  { metadataIssuer :: Text
  , metadataAuthorizationEndpoint :: Text
  , metadataTokenEndpoint :: Text
  , metadataIntrospectionEndpoint :: Text
  , metadataRevocationEndpoint :: Text
  , metadataDeviceEndpoint :: Text
  , metadataKeysUri :: Text
  , metadataRegistrationEndpoint :: Text
  , metadataPushedEndpoint :: Text
  , metadataResponseTypes :: [Text]
  , metadataGrantTypes :: [Text]
  , metadataAuthMethods :: [Text]
  , metadataChallengeMethods :: [Text]
  , metadataScopes :: [Text]
  , metadataIssuerParameter :: Bool
  }
  deriving stock (Eq, Show)

instance ToJSON Metadata where
  toJSON m =
    object $
      [ "issuer" .= metadataIssuer m
      , "authorization_endpoint" .= metadataAuthorizationEndpoint m
      , "token_endpoint" .= metadataTokenEndpoint m
      , "introspection_endpoint" .= metadataIntrospectionEndpoint m
      , "revocation_endpoint" .= metadataRevocationEndpoint m
      , "device_authorization_endpoint" .= metadataDeviceEndpoint m
      , "jwks_uri" .= metadataKeysUri m
      , "registration_endpoint" .= metadataRegistrationEndpoint m
      , "pushed_authorization_request_endpoint" .= metadataPushedEndpoint m
      , "response_types_supported" .= metadataResponseTypes m
      , "grant_types_supported" .= metadataGrantTypes m
      , "token_endpoint_auth_methods_supported" .= metadataAuthMethods m
      , "code_challenge_methods_supported" .= metadataChallengeMethods m
      , "authorization_response_iss_parameter_supported"
          .= metadataIssuerParameter m
      ]
        <> listed "scopes_supported" (metadataScopes m)

instance FromJSON Metadata where
  parseJSON = withObject "Metadata" $ \o ->
    Metadata
      <$> o .: "issuer"
      <*> o .: "authorization_endpoint"
      <*> o .: "token_endpoint"
      <*> o .: "introspection_endpoint"
      <*> o .: "revocation_endpoint"
      <*> o .: "device_authorization_endpoint"
      <*> o .: "jwks_uri"
      <*> o .: "registration_endpoint"
      <*> o .: "pushed_authorization_request_endpoint"
      <*> o .: "response_types_supported"
      <*> o .: "grant_types_supported"
      <*> o .: "token_endpoint_auth_methods_supported"
      <*> o .: "code_challenge_methods_supported"
      <*> o .:? "scopes_supported" .!= []
      <*> o .:? "authorization_response_iss_parameter_supported" .!= False

data DeviceResponse = DeviceResponse
  { deviceResponseCode :: Text
  , deviceResponseUserCode :: Text
  , deviceResponseVerification :: Text
  , deviceResponseVerificationComplete :: Text
  , deviceResponseExpiresIn :: Int
  , deviceResponseInterval :: Int
  }
  deriving stock (Eq, Show)

instance ToJSON DeviceResponse where
  toJSON r =
    object
      [ "device_code" .= deviceResponseCode r
      , "user_code" .= deviceResponseUserCode r
      , "verification_uri" .= deviceResponseVerification r
      , "verification_uri_complete" .= deviceResponseVerificationComplete r
      , "expires_in" .= deviceResponseExpiresIn r
      , "interval" .= deviceResponseInterval r
      ]

instance FromJSON DeviceResponse where
  parseJSON = withObject "DeviceResponse" $ \o ->
    DeviceResponse
      <$> o .: "device_code"
      <*> o .: "user_code"
      <*> o .: "verification_uri"
      <*> (fromMaybe "" <$> o .:? "verification_uri_complete")
      <*> (fromMaybe 0 <$> lenientNumber o "expires_in")
      <*> (fromMaybe 5 <$> lenientNumber o "interval")

data RegistrationResponse = RegistrationResponse
  { registeredClientId :: Text
  , registeredClientSecret :: Maybe Text
  , registeredAccess :: Maybe Text
  , registeredManagementUri :: Maybe Text
  , registeredRedirectUris :: [Text]
  , registeredGrantTypes :: [Text]
  , registeredAuthMethod :: Text
  , registeredScope :: Maybe Text
  }
  deriving stock (Eq, Show)

instance ToJSON RegistrationResponse where
  toJSON r =
    object $
      [ "client_id" .= registeredClientId r
      , "redirect_uris" .= registeredRedirectUris r
      , "grant_types" .= registeredGrantTypes r
      , "token_endpoint_auth_method" .= registeredAuthMethod r
      ]
        <> optional' "client_secret" (registeredClientSecret r)
        <> optional' "registration_access_token" (registeredAccess r)
        <> optional' "registration_client_uri" (registeredManagementUri r)
        <> optional' "scope" (registeredScope r)

instance FromJSON RegistrationResponse where
  parseJSON = withObject "RegistrationResponse" $ \o ->
    RegistrationResponse
      <$> o .: "client_id"
      <*> o .:? "client_secret"
      <*> o .:? "registration_access_token"
      <*> o .:? "registration_client_uri"
      <*> o .: "redirect_uris"
      <*> o .: "grant_types"
      <*> o .: "token_endpoint_auth_method"
      <*> o .:? "scope"

data PushedResponse = PushedResponse
  { pushedResponseUri :: Text
  , pushedResponseExpiresIn :: Int
  }
  deriving stock (Eq, Show)

instance ToJSON PushedResponse where
  toJSON r =
    object
      [ "request_uri" .= pushedResponseUri r
      , "expires_in" .= pushedResponseExpiresIn r
      ]

instance FromJSON PushedResponse where
  parseJSON = withObject "PushedResponse" $ \o ->
    PushedResponse
      <$> o .: "request_uri"
      <*> (fromMaybe 0 <$> lenientNumber o "expires_in")

data HealthResponse = HealthResponse
  { healthReady :: Bool
  , healthDependencies :: [(Text, Text)]
  }
  deriving stock (Eq, Show)

instance ToJSON HealthResponse where
  toJSON r =
    object
      [ "status" .= (if healthReady r then "pass" else "fail" :: Text)
      , "checks"
          .= object [fromText name .= condition | (name, condition) <- healthDependencies r]
      ]

instance FromJSON HealthResponse where
  parseJSON = withObject "HealthResponse" $ \o -> do
    status <- o .: "status"
    pure (HealthResponse (status == ("pass" :: Text)) [])

data ResourceMetadata = ResourceMetadata
  { resourceIdentifier :: Text
  , resourceAuthorizationServers :: [Text]
  , resourceScopes :: [Text]
  , resourceBearerMethods :: [Text]
  }
  deriving stock (Eq, Show)

instance ToJSON ResourceMetadata where
  toJSON r =
    object
      [ "resource" .= resourceIdentifier r
      , "authorization_servers" .= resourceAuthorizationServers r
      , "scopes_supported" .= resourceScopes r
      , "bearer_methods_supported" .= resourceBearerMethods r
      ]

instance FromJSON ResourceMetadata where
  parseJSON = withObject "ResourceMetadata" $ \o ->
    ResourceMetadata
      <$> o .: "resource"
      <*> o .: "authorization_servers"
      <*> o .: "scopes_supported"
      <*> o .: "bearer_methods_supported"

lenientNumber :: Object -> Key -> Parser (Maybe Int)
lenientNumber members name = case KeyMap.lookup name members of
  Nothing -> pure Nothing
  Just (Number value) -> pure (Just (truncate value))
  Just (String value) -> pure (readMaybe (T.unpack value))
  Just _ -> pure Nothing

lenientFlag :: Object -> Key -> Parser Bool
lenientFlag members name = case KeyMap.lookup name members of
  Just (Bool value) -> pure value
  Just (String "true") -> pure True
  Just (String "false") -> pure False
  _ -> pure False
