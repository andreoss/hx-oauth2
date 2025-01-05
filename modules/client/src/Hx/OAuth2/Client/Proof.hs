module Hx.OAuth2.Client.Proof
  ( proofFor
  , boundTokenType
  ) where

import Data.Aeson (Value, object, (.=))
import Data.Text (Text)
import Hx.OAuth2.Core.Time (Instant (..))
import Hx.OAuth2.Core.Types (Jti (..))
import Hx.OAuth2.Jose.Keys (SigningKey, publishedKey)
import Hx.OAuth2.Jose.Sign (signCompactWith)

boundTokenType :: Text
boundTokenType = "DPoP"

proofFor
  :: SigningKey
  -> Text
  -> Text
  -> Maybe Text
  -> Jti
  -> Instant
  -> Either Text Text
proofFor key method target nonce (Jti identifier) (Instant issued) =
  signCompactWith key "dpop+jwt" ["jwk" .= publishedKey key] claims
 where
  claims :: Value
  claims =
    object
      ( [ "jti" .= identifier
        , "htm" .= method
        , "htu" .= target
        , "iat" .= (truncate issued :: Int)
        ]
          <> ["nonce" .= value | Just value <- [nonce]]
      )
