module Hx.OAuth2.Server.Observe (
  Meter (..),
  uncounted,
  newCounters,
  correlated,
  correlationName,
) where

import Control.Concurrent.STM (
  atomically,
  modifyTVar',
  newTVarIO,
  readTVarIO,
 )
import Control.Monad.IO.Class (MonadIO (..))
import Data.CaseInsensitive qualified as CI
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Text.Encoding qualified as TE
import Network.Wai (
  Middleware,
  mapResponseHeaders,
  requestHeaders,
 )

newtype Meter m = Meter
  { counted :: Text -> Text -> m ()
  }

uncounted :: (Applicative m) => Meter m
uncounted = Meter (\_ _ -> pure ())

newCounters :: (MonadIO m) => IO (Meter m, IO (Map (Text, Text) Int))
newCounters = do
  counts <- newTVarIO Map.empty
  pure
    ( Meter
        ( \endpoint outcome ->
            liftIO
              ( atomically
                  (modifyTVar' counts (Map.insertWith (+) (endpoint, outcome) 1))
              )
        )
    , readTVarIO counts
    )

correlationName :: Text
correlationName = "X-Request-Id"

correlated :: Middleware
correlated next request respond =
  next request (respond . mapResponseHeaders (carry given))
 where
  given =
    lookup
      (CI.mk (TE.encodeUtf8 correlationName))
      (requestHeaders request)
  carry Nothing headers = headers
  carry (Just value) headers =
    (CI.mk (TE.encodeUtf8 correlationName), value)
      : filter ((/= CI.mk (TE.encodeUtf8 correlationName)) . fst) headers
