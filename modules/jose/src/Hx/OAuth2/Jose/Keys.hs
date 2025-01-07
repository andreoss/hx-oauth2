module Hx.OAuth2.Jose.Keys (
  SigningKey (..),
  KeySet,
  keySetOf,
  keySetKeys,
  signingKey,
  publishedKey,
  renderKeySet,
  rotateInto,
  retire,
) where

import Data.Aeson (Value (..), object, toJSON, (.=))
import Data.Aeson.Key (Key)
import Data.Aeson.KeyMap qualified as KeyMap
import Data.List (find)
import Data.Text (Text)
import Hx.OAuth2.Core.Types (KeyId (..))
import Jose.Jwa (JwsAlg)
import Jose.Jwk (Jwk)

data SigningKey = SigningKey
  { signingKeyId :: KeyId
  , signingKeyAlgorithm :: JwsAlg
  , signingKeyMaterial :: Jwk
  }

newtype KeySet = KeySet {keySetKeys :: [SigningKey]}

keySetOf :: [SigningKey] -> KeySet
keySetOf = KeySet

signingKey :: KeySet -> Maybe KeyId -> Maybe SigningKey
signingKey (KeySet keys) wanted = case (wanted, keys) of
  (Nothing, key : _) -> Just key
  (Nothing, []) -> Nothing
  (Just identifier, _) -> find ((== identifier) . signingKeyId) keys

publishedKey :: SigningKey -> Value
publishedKey key =
  case toJSON (signingKeyMaterial key) of
    Object members -> Object (fixed <> KeyMap.filterWithKey public members)
    _ -> Object fixed
 where
  fixed =
    KeyMap.fromList
      [ ("kid", toJSON (identifier (signingKeyId key)))
      , ("use", toJSON ("sig" :: Text))
      , ("alg", toJSON (signingKeyAlgorithm key))
      ]
  identifier (KeyId t) = t
  public name _ = name `elem` allowed
  allowed = ["kty", "crv", "x", "y", "n", "e"] :: [Key]

renderKeySet :: KeySet -> Value
renderKeySet (KeySet keys) = object ["keys" .= map publishedKey keys]

rotateInto :: SigningKey -> KeySet -> KeySet
rotateInto key (KeySet keys) =
  KeySet (key : filter ((/= signingKeyId key) . signingKeyId) keys)

retire :: KeyId -> KeySet -> KeySet
retire identifier (KeySet keys) =
  KeySet (filter ((/= identifier) . signingKeyId) keys)
