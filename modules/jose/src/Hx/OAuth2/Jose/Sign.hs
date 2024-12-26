module Hx.OAuth2.Jose.Sign
  ( signCompact
  , verifyCompact
  , generateSigningKey
  , permittedAlgorithms
  ) where

import Crypto.PubKey.RSA (private_pub)
import Data.Aeson
  ( Value (..)
  , decodeStrict
  , encode
  , object
  , toJSON
  , (.=)
  )
import qualified Data.Aeson.KeyMap as KeyMap
import Data.Bifunctor (first)
import Data.ByteString (ByteString)
import qualified Data.ByteString.Lazy as BL
import Data.Text (Text)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Hx.OAuth2.Core.Types (KeyId (..))
import Hx.OAuth2.Jose.Base64 (decodeBase64Url, encodeBase64Url)
import Hx.OAuth2.Jose.Keys (SigningKey (..))
import Jose.Internal.Crypto (rsaSign, rsaVerify)
import Jose.Jwa (Alg (..), JwsAlg (..))
import Jose.Jwk (Jwk (..), KeyUse (..), generateRsaKeyPair)
import qualified Jose.Jwt as Jwt

permittedAlgorithms :: [JwsAlg]
permittedAlgorithms = [RS256, RS384, RS512]

signCompact :: SigningKey -> Text -> Value -> Either Text Text
signCompact key kind claims
  | signingKeyAlgorithm key `notElem` permittedAlgorithms =
      Left "the algorithm is not permitted"
  | otherwise = do
      signature <- signWith key (TE.encodeUtf8 input)
      pure (input <> "." <> encodeBase64Url signature)
 where
  input = part (header key kind) <> "." <> part claims
  part = encodeBase64Url . BL.toStrict . encode

header :: SigningKey -> Text -> Value
header key kind =
  object
    [ "alg" .= signingKeyAlgorithm key
    , "typ" .= kind
    , "kid" .= named (signingKeyId key)
    ]
 where
  named (KeyId t) = t

signWith :: SigningKey -> ByteString -> Either Text ByteString
signWith key input = case signingKeyMaterial key of
  RsaPrivateJwk private _ _ _ ->
    first (T.pack . show) (rsaSign Nothing (signingKeyAlgorithm key) private input)
  _ -> Left "the key cannot sign"

verifyCompact :: SigningKey -> Text -> Text -> Either Text Value
verifyCompact key kind compact = case T.splitOn "." compact of
  [rendered, payload, signature] -> do
    raw <- decodeBase64Url signature
    parts <- decodeBase64Url rendered
    claims <- decodeBase64Url payload
    described <- note "the header does not decode" (decodeStrict parts)
    checkHeader described
    if verifyWith key (TE.encodeUtf8 (rendered <> "." <> payload)) raw
      then note "the claims do not decode" (decodeStrict claims)
      else Left "the signature does not hold"
  _ -> Left "not a compact signature"
 where
  note message = maybe (Left message) Right
  checkHeader described = case described of
    Object members
      | KeyMap.lookup "alg" members
          == Just (toJSON (signingKeyAlgorithm key))
      , KeyMap.lookup "typ" members == Just (toJSON kind) ->
          Right ()
    _ -> Left "the header is not the one expected"

verifyWith
  :: SigningKey
  -> ByteString
  -> ByteString
  -> Bool
verifyWith key input signature = case signingKeyMaterial key of
  RsaPrivateJwk private _ _ _ ->
    rsaVerify (signingKeyAlgorithm key) (private_pub private) input signature
  RsaPublicJwk public _ _ _ ->
    rsaVerify (signingKeyAlgorithm key) public input signature
  _ -> False

generateSigningKey :: Int -> Text -> JwsAlg -> IO SigningKey
generateSigningKey width name algorithm = do
  (_, private) <-
    generateRsaKeyPair width (Jwt.KeyId name) Sig (Just (Signed algorithm))
  pure (SigningKey (KeyId name) algorithm private)
