module Hx.OAuth2.Jose.Thumbprint
  ( thumbprintOf
  , thumbprintOfValue
  ) where

import Data.Aeson (Value (..), toJSON)
import qualified Data.Aeson.Key as Key
import qualified Data.Aeson.KeyMap as KeyMap
import Data.List (sort)
import Data.Text (Text)
import qualified Data.Text as T
import Hx.OAuth2.Jose.Base64 (encodeBase64Url)
import Hx.OAuth2.Jose.Digest (sha256Text)
import Jose.Jwk (Jwk)

thumbprintOf :: Jwk -> Either Text Text
thumbprintOf = thumbprintOfValue . toJSON

thumbprintOfValue :: Value -> Either Text Text
thumbprintOfValue described = case described of
  Object members -> case KeyMap.lookup "kty" members of
    Just (String "RSA") -> over members ["e", "kty", "n"]
    Just (String "EC") -> over members ["crv", "kty", "x", "y"]
    Just (String "OKP") -> over members ["crv", "kty", "x"]
    _ -> Left "the key type is not one we thumbprint"
  _ -> Left "the key is not an object"
 where
  over members required = do
    taken <- traverse (member members) (sort required)
    pure (encodeBase64Url (sha256Text (canonical taken)))
  member members name = case KeyMap.lookup (Key.fromText name) members of
    Just (String value) -> Right (name, value)
    _ -> Left ("the key has no " <> name)
  canonical taken =
    "{" <> T.intercalate "," (map rendered taken) <> "}"
  rendered (name, value) = quoted name <> ":" <> quoted value
  quoted t = "\"" <> t <> "\""
