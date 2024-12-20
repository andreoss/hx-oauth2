module Hx.OAuth2.Http.Wire
  ( TokenResponse (..)
  , ErrorResponse (..)
  , errorResponseOf
  ) where

import Data.Aeson
  ( FromJSON (..)
  , ToJSON (..)
  , object
  , withObject
  , (.:)
  , (.:?)
  , (.=)
  )
import Data.Aeson.Key (fromText)
import Data.Aeson.Types (Pair)
import Data.Maybe (catMaybes)
import Data.Text (Text)
import Hx.OAuth2.Core.Error (OAuthError (..), errorCodeText)
import Hx.OAuth2.Core.Types (StateValue (..))

data TokenResponse = TokenResponse
  { responseAccessToken :: Text
  , responseTokenType :: Text
  , responseExpiresIn :: Int
  , responseRefreshToken :: Maybe Text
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
        <> optional' "scope" (responseScope r)

instance FromJSON TokenResponse where
  parseJSON = withObject "TokenResponse" $ \o ->
    TokenResponse
      <$> o .: "access_token"
      <*> o .: "token_type"
      <*> o .: "expires_in"
      <*> o .:? "refresh_token"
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

errorResponseOf :: OAuthError -> ErrorResponse
errorResponseOf e =
  ErrorResponse
    { responseError = errorCodeText (errorCode e)
    , responseErrorDescription = errorDescription e
    , responseErrorUri = errorUri e
    , responseState = fmap (\(StateValue s) -> s) (errorState e)
    }
