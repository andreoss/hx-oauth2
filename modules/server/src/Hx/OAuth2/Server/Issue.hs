module Hx.OAuth2.Server.Issue
  ( freshSecret
  , fingerprintOf
  ) where

import Data.Text (Text)
import Hx.OAuth2.Core.Entropy (MonadEntropy (..), tokenBytes)
import Hx.OAuth2.Core.Types (Fingerprint (..))
import Hx.OAuth2.Jose.Base64 (encodeBase64Url)
import Hx.OAuth2.Jose.Digest (sha256Text)

freshSecret :: (MonadEntropy m) => m Text
freshSecret = encodeBase64Url <$> entropy tokenBytes

fingerprintOf :: Text -> Fingerprint
fingerprintOf = Fingerprint . sha256Text
