module Hx.OAuth2.Jose.Digest
  ( sha256
  , sha256Text
  , constantTimeEq
  , hashSecret
  , verifySecret
  , challengeOf
  ) where

import Crypto.Hash (SHA256 (..), hashWith)
import Data.ByteArray (constEq, convert)
import Data.ByteString (ByteString)
import Data.Text (Text)
import qualified Data.Text.Encoding as TE
import Hx.OAuth2.Core.Client (SecretHash (..))
import Hx.OAuth2.Core.Types
  ( CodeChallenge (..)
  , CodeVerifier (..)
  , Sensitive (..)
  )
import Hx.OAuth2.Jose.Base64 (encodeBase64Url)

sha256 :: ByteString -> ByteString
sha256 = convert . hashWith SHA256

sha256Text :: Text -> ByteString
sha256Text = sha256 . TE.encodeUtf8

constantTimeEq :: ByteString -> ByteString -> Bool
constantTimeEq = constEq

hashSecret :: (Sensitive a) => a -> SecretHash
hashSecret = SecretHash . sha256Text . reveal

verifySecret :: (Sensitive a) => SecretHash -> a -> Bool
verifySecret (SecretHash stored) presented =
  constantTimeEq stored (sha256Text (reveal presented))

challengeOf :: CodeVerifier -> CodeChallenge
challengeOf (CodeVerifier v) =
  CodeChallenge (encodeBase64Url (sha256Text v))
