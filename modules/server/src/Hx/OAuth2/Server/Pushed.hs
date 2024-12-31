module Hx.OAuth2.Server.Pushed
  ( Pushed (..)
  , push
  , pull
  , requestUriPrefix
  ) where

import Data.Text (Text)
import qualified Data.Text as T
import Hx.OAuth2.Core.Client (Client (..))
import Hx.OAuth2.Core.Entropy (MonadEntropy)
import Hx.OAuth2.Core.Error
  ( ErrorCode (..)
  , OAuthError
  , describe
  , oauthError
  )
import Hx.OAuth2.Core.Time
  ( Lifetimes (..)
  , MonadClock (..)
  , Seconds
  , expiresAt
  )
import Hx.OAuth2.Core.Types (ClientId)
import Hx.OAuth2.Server.Issue (fingerprintOf, freshSecret)
import Hx.OAuth2.Store.Ports
  ( RequestStore (..)
  , StoredRequest (..)
  )

data Pushed = Pushed
  { pushedUri :: Text
  , pushedExpiresIn :: Seconds
  }
  deriving stock (Eq, Show)

requestUriPrefix :: Text
requestUriPrefix = "urn:ietf:params:oauth:request_uri:"

push
  :: (MonadClock m, MonadEntropy m)
  => RequestStore m
  -> Lifetimes
  -> Client
  -> [(Text, Text)]
  -> m Pushed
push store lifetimes client parameters = do
  current <- now
  secret <- freshSecret
  saveRequest
    store
    (fingerprintOf secret)
    StoredRequest
      { requestClient = clientIdentifier client
      , requestParams = parameters
      , requestExpiry = expiresAt current (authorizationCodeTtl lifetimes)
      }
  pure
    Pushed
      { pushedUri = requestUriPrefix <> secret
      , pushedExpiresIn = authorizationCodeTtl lifetimes
      }

pull
  :: (MonadClock m)
  => RequestStore m
  -> ClientId
  -> Text
  -> m (Either OAuthError [(Text, Text)])
pull store identifier uri = case T.stripPrefix requestUriPrefix uri of
  Nothing -> pure (Left unsupported)
  Just secret -> do
    current <- now
    found <- consumeRequest store (fingerprintOf secret) current
    pure $ case found of
      Just held | requestClient held == identifier -> Right (requestParams held)
      _ -> Left unsupported

unsupported :: OAuthError
unsupported =
  describe "the request uri is not usable" (oauthError RequestUriNotSupported)
