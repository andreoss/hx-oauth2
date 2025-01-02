module Hx.OAuth2.Server.Audit
  ( Event (..)
  , Audit (..)
  , silent
  , collected
  ) where

import Control.Concurrent.STM
  ( atomically
  , modifyTVar'
  , newTVarIO
  , readTVarIO
  )
import Control.Monad.IO.Class (MonadIO (..))
import Data.Text (Text)
import Hx.OAuth2.Core.Types (ClientId, Subject)

data Event
  = TokenIssued ClientId (Maybe Subject) Text
  | TokenWithdrawn ClientId
  | GrantReplayed ClientId
  | AuthenticationFailed ClientId
  | ClientRegistered ClientId
  deriving stock (Eq, Show)

newtype Audit m = Audit
  { record :: Event -> m ()
  }

silent :: (Applicative m) => Audit m
silent = Audit (const (pure ()))

collected :: (MonadIO m) => IO (Audit m, IO [Event])
collected = do
  kept <- newTVarIO []
  pure
    ( Audit (\event -> liftIO (atomically (modifyTVar' kept (event :))))
    , reverse <$> readTVarIO kept
    )
