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
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Hx.OAuth2.Core.Client (Client, clientIdentifier)
import Hx.OAuth2.Core.Time (Instant, hasExpired)
import Hx.OAuth2.Core.Types (ClientId, Fingerprint)
import Hx.OAuth2.Store.Ports
  ( ClientStore (..)
  , CodeStore (..)
  , StoredCode (..)
  , StoredToken (..)
  , TokenStore (..)
  )

newClientStore :: [Client] -> IO (ClientStore IO)
newClientStore clients = do
  registry <- newTVarIO (Map.fromList [(clientIdentifier c, c) | c <- clients])
  pure (ClientStore (lookupIn registry))
 where
  lookupIn :: TVar (Map ClientId Client) -> ClientId -> IO (Maybe Client)
  lookupIn registry cid = Map.lookup cid <$> atomically (readTVar registry)

newCodeStore :: IO (CodeStore IO)
newCodeStore = do
  codes <- newTVarIO Map.empty
  pure
    CodeStore
      { saveCode = \fp c -> atomically (modifyTVar' codes (Map.insert fp c))
      , consumeCode = \fp t -> atomically (take' codes fp t)
      }
 where
  take' codes fp current = do
    held <- readTVar codes
    case Map.lookup fp held of
      Nothing -> pure Nothing
      Just c -> do
        writeTVar codes (Map.delete fp held)
        pure (if hasExpired (codeExpiry c) current then Nothing else Just c)

newTokenStore :: IO (TokenStore IO)
newTokenStore = do
  tokens <- newTVarIO Map.empty
  pure
    TokenStore
      { saveToken = \fp t -> atomically (modifyTVar' tokens (Map.insert fp t))
      , findToken = \fp t -> atomically (read' tokens fp t)
      , deleteToken = \fp -> atomically (modifyTVar' tokens (Map.delete fp))
      }
 where
  read' :: TVar (Map Fingerprint StoredToken) -> Fingerprint -> Instant -> STM (Maybe StoredToken)
  read' tokens fp current = do
    held <- readTVar tokens
    case Map.lookup fp held of
      Nothing -> pure Nothing
      Just t
        | hasExpired (tokenExpiry t) current -> do
            writeTVar tokens (Map.delete fp held)
            pure Nothing
        | otherwise -> pure (Just t)
