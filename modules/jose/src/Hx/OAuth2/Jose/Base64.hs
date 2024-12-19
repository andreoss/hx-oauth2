module Hx.OAuth2.Jose.Base64
  ( encodeBase64Url
  , decodeBase64Url
  , isBase64Url
  , decodeBase64
  , encodeBase64
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString.Base64 as B64Standard
import qualified Data.ByteString.Base64.URL as B64
import Data.Text (Text)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE

encodeBase64Url :: ByteString -> Text
encodeBase64Url = TE.decodeUtf8 . B64.encodeUnpadded

decodeBase64Url :: Text -> Either Text ByteString
decodeBase64Url t =
  case B64.decodeUnpadded (TE.encodeUtf8 t) of
    Left e -> Left (T.pack e)
    Right b -> Right b

isBase64Url :: Text -> Bool
isBase64Url = either (const False) (const True) . decodeBase64Url

decodeBase64 :: Text -> Either Text ByteString
decodeBase64 t =
  case B64Standard.decode (TE.encodeUtf8 t) of
    Left e -> Left (T.pack e)
    Right b -> Right b

encodeBase64 :: ByteString -> Text
encodeBase64 = TE.decodeUtf8 . B64Standard.encode
