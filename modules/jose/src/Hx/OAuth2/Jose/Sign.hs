module Hx.OAuth2.Jose.Sign
  ( signCompact
  , signCompactWith
  , verifyCompact
  , generateSigningKey
  , permittedAlgorithms
  , verifyWithKey
  , verifyWithSecret
  , signWithSecret
  ) where

import Crypto.PubKey.RSA (private_pub)
import Data.Aeson
  ( Result (..)
  , Value (..)
  , decodeStrict
  , encode
  , fromJSON
  , object
  , toJSON
  , (.=)
  )
import qualified Data.Aeson.Key as Key
import Data.Aeson.Types (Pair)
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
import Jose.Internal.Crypto
  ( ecVerify
  , hmacSign
  , hmacVerify
  , rsaSign
  , rsaVerify
  )
import Jose.Jwa (Alg (..), JwsAlg (..))
import Jose.Jwk (Jwk (..), KeyUse (..), generateRsaKeyPair, isPublic)
import qualified Jose.Jwt as Jwt

permittedAlgorithms :: [JwsAlg]
permittedAlgorithms = [RS256, RS384, RS512]

signCompact :: SigningKey -> Text -> Value -> Either Text Text
signCompact key kind = signCompactWith key kind []

signCompactWith
  :: SigningKey -> Text -> [Pair] -> Value -> Either Text Text
signCompactWith key kind extra claims
  | signingKeyAlgorithm key `notElem` permittedAlgorithms =
      Left "the algorithm is not permitted"
  | otherwise = do
      signature <- signWith key (TE.encodeUtf8 input)
      pure (input <> "." <> encodeBase64Url signature)
 where
  input = part described <> "." <> part claims
  described = case (header key kind, object extra) of
    (Object ours, Object theirs) -> Object (ours <> theirs)
    (ours, _) -> ours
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

verifyWithKey :: Value -> Maybe Text -> Text -> Either Text Value
verifyWithKey described kind compact = case T.splitOn "." compact of
  [rendered, payload, signature] -> do
    raw <- decodeBase64Url signature
    parts <- decodeBase64Url rendered
    claims <- decodeBase64Url payload
    header' <- note "the header does not decode" (decodeStrict parts)
    algorithm <- named header' "alg"
    if maybe False (\wanted -> named header' "typ" /= Right wanted) kind
      then Left "the header is not the one expected"
      else do
        chosen <- algorithmOf algorithm
        key <- note "the key does not parse" (fromJSON' described)
        if holds key chosen (TE.encodeUtf8 (rendered <> "." <> payload)) raw
          then note "the claims do not decode" (decodeStrict claims)
          else Left "the signature does not hold"
  _ -> Left "not a compact signature"
 where
  note message = maybe (Left message) Right
  named (Object members) name = case KeyMap.lookup (Key.fromText name) members of
    Just (String value) -> Right value
    _ -> Left ("the header has no " <> name)
  named _ _ = Left "the header is not an object"

algorithmOf :: Text -> Either Text JwsAlg
algorithmOf name = case name of
  "RS256" -> Right RS256
  "ES256" -> Right ES256
  _ -> Left "the algorithm is not permitted"

holds :: Jwk -> JwsAlg -> ByteString -> ByteString -> Bool
holds key algorithm input signature = case key of
  RsaPublicJwk public _ _ _ -> rsaVerify algorithm public input signature
  EcPublicJwk public _ _ _ _ -> ecVerify algorithm public input signature
  _ -> False

fromJSON' :: Value -> Maybe Jwk
fromJSON' described = case fromJSON described of
  Success key | isPublic key -> Just key
  _ -> Nothing

verifyWithSecret :: Text -> Text -> Either Text Value
verifyWithSecret secret compact = case T.splitOn "." compact of
  [rendered, payload, signature] -> do
    raw <- decodeBase64Url signature
    parts <- decodeBase64Url rendered
    claims <- decodeBase64Url payload
    header' <- note "the header does not decode" (decodeStrict parts)
    algorithm <- named header'
    if algorithm /= ("HS256" :: Text)
      then Left "the algorithm is not permitted"
      else
        if hmacVerify
          HS256
          (TE.encodeUtf8 secret)
          (TE.encodeUtf8 (rendered <> "." <> payload))
          raw
          then note "the claims do not decode" (decodeStrict claims)
          else Left "the signature does not hold"
  _ -> Left "not a compact signature"
 where
  note message = maybe (Left message) Right
  named (Object members) = case KeyMap.lookup "alg" members of
    Just (String value) -> Right value
    _ -> Left "the header has no alg"
  named _ = Left "the header is not an object"

signWithSecret :: Text -> Value -> Either Text Text
signWithSecret secret claims = do
  signature <-
    first
      (T.pack . show)
      (hmacSign HS256 (TE.encodeUtf8 secret) (TE.encodeUtf8 input))
  pure (input <> "." <> encodeBase64Url signature)
 where
  input = part described <> "." <> part claims
  described = object ["alg" .= ("HS256" :: Text), "typ" .= ("JWT" :: Text)]
  part = encodeBase64Url . BL.toStrict . encode
