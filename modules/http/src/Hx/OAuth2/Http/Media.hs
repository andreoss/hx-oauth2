module Hx.OAuth2.Http.Media
  ( JwkSetJson
  ) where

import Data.Aeson (FromJSON, ToJSON, eitherDecode, encode)
import Network.HTTP.Media ((//))
import Servant.API (Accept (..), MimeRender (..), MimeUnrender (..))

data JwkSetJson

instance Accept JwkSetJson where
  contentType _ = "application" // "jwk-set+json"

instance (ToJSON a) => MimeRender JwkSetJson a where
  mimeRender _ = encode

instance (FromJSON a) => MimeUnrender JwkSetJson a where
  mimeUnrender _ = eitherDecode
