module Hx.OAuth2.Server.Limit
  ( Allowance (..)
  , Limiter (..)
  , unlimited
  , newFixedWindow
  ) where

import Control.Concurrent.STM
  ( STM
  , TVar
  , atomically
  , modifyTVar'
  , newTVarIO
  , readTVar
  )
import Control.Monad.IO.Class (MonadIO (..))
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Text (Text)
import Hx.OAuth2.Core.Time (Instant (..), Seconds (..))

data Allowance
  = Allowed
  | TooMany Seconds
  deriving stock (Eq, Show)

newtype Limiter m = Limiter
  { admit :: Text -> Instant -> m Allowance
  }

unlimited :: (Applicative m) => Limiter m
unlimited = Limiter (\_ _ -> pure Allowed)

newFixedWindow :: (MonadIO m) => Int -> Seconds -> IO (Limiter m)
newFixedWindow allowance window = do
  counters <- newTVarIO Map.empty
  pure (Limiter (\key current -> liftIO (atomically (step counters key current))))
 where
  Seconds width = window
  step
    :: TVar (Map Text (Instant, Int))
    -> Text
    -> Instant
    -> STM Allowance
  step counters key current@(Instant t) = do
    held <- readTVar counters
    case Map.lookup key held of
      Just (Instant started, seen)
        | t - started < fromIntegral width ->
            if seen >= allowance
              then
                pure
                  ( TooMany
                      (Seconds (max 1 (width - truncate (t - started))))
                  )
              else do
                modifyTVar'
                  counters
                  (Map.insert key (Instant started, seen + 1))
                pure Allowed
      _ -> do
        modifyTVar' counters (Map.insert key (current, 1))
        pure Allowed
