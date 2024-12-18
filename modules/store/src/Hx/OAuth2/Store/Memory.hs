module Hx.OAuth2.Store.Memory
  ( newClientStore
  , newCodeStore
  , newTokenStore
  ) where

import Control.Concurrent.STM
  ( STM
  , TVar
  , atomically
  , modifyTVar'
  , newTVarIO
  , readTVar
  , writeTVar
  )
import Control.Monad.IO.Class (MonadIO (..))
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Hx.OAuth2.Core.Client (Client, clientIdentifier)
import Hx.OAuth2.Core.Time (Instant, hasExpired)
import Hx.OAuth2.Core.Types (ClientId, Fingerprint)
import Hx.OAuth2.Store.Ports
  ( ClientStore (..)
  , CodeOutcome (..)
  , CodeStore (..)
  , StoredCode (..)
  , StoredToken (..)
  , TokenStore (..)
  )

newClientStore :: (MonadIO m) => [Client] -> IO (ClientStore m)
newClientStore clients = do
  registry <- newTVarIO (Map.fromList [(clientIdentifier c, c) | c <- clients])
  pure (ClientStore (\cid -> liftIO (lookupIn registry cid)))
 where
  lookupIn :: TVar (Map ClientId Client) -> ClientId -> IO (Maybe Client)
  lookupIn registry cid = Map.lookup cid <$> atomically (readTVar registry)

newCodeStore :: (MonadIO m) => IO (CodeStore m)
newCodeStore = do
  live <- newTVarIO Map.empty
  spent <- newTVarIO Map.empty
  pure
    CodeStore
      { saveCode = \fp c -> liftIO (atomically (modifyTVar' live (Map.insert fp c)))
      , consumeCode = \fp t -> liftIO (atomically (take' live spent fp t))
      , recordIssued = \code token ->
          liftIO (atomically (modifyTVar' spent (Map.adjust (token :) code)))
      }
 where
  take'
    :: TVar (Map Fingerprint StoredCode)
    -> TVar (Map Fingerprint [Fingerprint])
    -> Fingerprint
    -> Instant
    -> STM CodeOutcome
  take' live spent fp current = do
    held <- readTVar live
    case Map.lookup fp held of
      Just c -> do
        writeTVar live (Map.delete fp held)
        if hasExpired (codeExpiry c) current
          then pure CodeExpired
          else do
            modifyTVar' spent (Map.insert fp [])
            pure (CodeFresh c)
      Nothing -> do
        taken <- readTVar spent
        pure (maybe CodeUnknown CodeReplayed (Map.lookup fp taken))

newTokenStore :: (MonadIO m) => IO (TokenStore m)
newTokenStore = do
  tokens <- newTVarIO Map.empty
  pure
    TokenStore
      { saveToken = \fp t -> liftIO (atomically (modifyTVar' tokens (Map.insert fp t)))
      , findToken = \fp t -> liftIO (atomically (read' tokens fp t))
      , deleteToken = \fp -> liftIO (atomically (modifyTVar' tokens (Map.delete fp)))
      }
 where
  read'
    :: TVar (Map Fingerprint StoredToken)
    -> Fingerprint
    -> Instant
    -> STM (Maybe StoredToken)
  read' tokens fp current = do
    held <- readTVar tokens
    case Map.lookup fp held of
      Nothing -> pure Nothing
      Just t
        | hasExpired (tokenExpiry t) current -> do
            writeTVar tokens (Map.delete fp held)
            pure Nothing
        | otherwise -> pure (Just t)
