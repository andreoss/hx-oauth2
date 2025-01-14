module Hx.OAuth2.Store.Memory (
  newClientStore,
  newCodeStore,
  newTokenStore,
  newRefreshStore,
  newDeviceStore,
  newRequestStore,
) where

import Control.Concurrent.STM (
  STM,
  TVar,
  atomically,
  modifyTVar',
  newTVarIO,
  readTVar,
  readTVarIO,
  writeTVar,
 )
import Control.Monad.IO.Class (MonadIO (..))
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Hx.OAuth2.Core.Client (Client, clientIdentifier)
import Hx.OAuth2.Core.Time (Instant, expiresAt, hasExpired)
import Hx.OAuth2.Core.Types (FamilyId, Fingerprint, UserCode)
import Hx.OAuth2.Store.Ports (
  ClientStore (..),
  CodeOutcome (..),
  CodeStore (..),
  DevicePoll (..),
  DeviceState (..),
  DeviceStore (..),
  RefreshOutcome (..),
  RefreshStore (..),
  RequestStore (..),
  StoredCode (..),
  StoredDevice (..),
  StoredRefresh (..),
  StoredRequest (..),
  StoredToken (..),
  TokenStore (..),
 )

newClientStore :: (MonadIO m) => [Client] -> IO (ClientStore m)
newClientStore clients = do
  registry <- newTVarIO (Map.fromList [(clientIdentifier c, c) | c <- clients])
  digests <- newTVarIO Map.empty
  pure
    ClientStore
      { findClient = \cid ->
          liftIO (Map.lookup cid <$> readTVarIO registry)
      , saveClient = \client digest ->
          liftIO . atomically $ do
            modifyTVar' registry (Map.insert (clientIdentifier client) client)
            modifyTVar' digests (Map.insert (clientIdentifier client) digest)
      , forgetClient = \cid ->
          liftIO . atomically $ do
            modifyTVar' registry (Map.delete cid)
            modifyTVar' digests (Map.delete cid)
      , registrationDigest = \cid ->
          liftIO (Map.lookup cid <$> readTVarIO digests)
      }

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
      , deleteToken =
          liftIO . atomically . modifyTVar' tokens . Map.delete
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

newRefreshStore :: (MonadIO m) => IO (RefreshStore m)
newRefreshStore = do
  live <- newTVarIO Map.empty
  spent <- newTVarIO Map.empty
  issued <- newTVarIO Map.empty
  lineage <- newTVarIO Map.empty
  pure
    RefreshStore
      { saveRefresh = \fp r ->
          liftIO . atomically $ do
            modifyTVar' live (Map.insert fp r)
            modifyTVar'
              lineage
              (Map.insertWith (<>) (refreshFamily r) [fp])
      , findRefresh = \fp t -> liftIO (atomically (read' live fp t))
      , consumeRefresh = \fp t ->
          liftIO (atomically (take' live spent fp t))
      , attachAccess = \family token ->
          liftIO . atomically $
            modifyTVar' issued (Map.insertWith (<>) family [token])
      , revokeFamily = \family ->
          liftIO . atomically $ do
            members <- Map.findWithDefault [] family <$> readTVar lineage
            modifyTVar' live (\m -> foldr Map.delete m members)
            modifyTVar' spent (\m -> foldr Map.delete m members)
            modifyTVar' lineage (Map.delete family)
            tokens <- Map.findWithDefault [] family <$> readTVar issued
            modifyTVar' issued (Map.delete family)
            pure tokens
      }
 where
  read'
    :: TVar (Map Fingerprint StoredRefresh)
    -> Fingerprint
    -> Instant
    -> STM (Maybe StoredRefresh)
  read' live fp current = do
    held <- readTVar live
    pure $ case Map.lookup fp held of
      Just r | not (hasExpired (refreshExpiry r) current) -> Just r
      _ -> Nothing

  take'
    :: TVar (Map Fingerprint StoredRefresh)
    -> TVar (Map Fingerprint FamilyId)
    -> Fingerprint
    -> Instant
    -> STM RefreshOutcome
  take' live spent fp current = do
    held <- readTVar live
    case Map.lookup fp held of
      Just r -> do
        writeTVar live (Map.delete fp held)
        modifyTVar' spent (Map.insert fp (refreshFamily r))
        pure $
          if hasExpired (refreshExpiry r) current
            then RefreshExpired
            else RefreshFresh r
      Nothing -> do
        taken <- readTVar spent
        pure (maybe RefreshUnknown RefreshReplayed (Map.lookup fp taken))

newDeviceStore :: (MonadIO m) => IO (DeviceStore m)
newDeviceStore = do
  waiting <- newTVarIO Map.empty
  pure
    DeviceStore
      { saveDevice = \fp d ->
          liftIO (atomically (modifyTVar' waiting (Map.insert fp d)))
      , pollDevice = \fp t -> liftIO (atomically (poll' waiting fp t))
      , decideDevice = \code state ->
          liftIO (atomically (decide' waiting code state))
      }
 where
  poll'
    :: TVar (Map Fingerprint StoredDevice)
    -> Fingerprint
    -> Instant
    -> STM DevicePoll
  poll' waiting fp current = do
    held <- readTVar waiting
    case Map.lookup fp held of
      Nothing -> pure DeviceGone
      Just d
        | hasExpired (deviceExpiry d) current -> do
            writeTVar waiting (Map.delete fp held)
            pure DeviceGone
        | tooSoon d -> pure DevicePollingTooFast
        | otherwise -> do
            writeTVar
              waiting
              (Map.insert fp d{devicePolledAt = Just current} held)
            case deviceState d of
              DevicePending -> pure DeviceWaiting
              DeviceDenied -> do
                writeTVar waiting (Map.delete fp held)
                pure DeviceRefused
              DeviceApproved _ -> do
                writeTVar waiting (Map.delete fp held)
                pure (DeviceGranted d)
       where
        tooSoon held' = case devicePolledAt held' of
          Nothing -> False
          Just before ->
            not (hasExpired (expiresAt before (deviceInterval d)) current)

  decide'
    :: TVar (Map Fingerprint StoredDevice)
    -> UserCode
    -> DeviceState
    -> STM Bool
  decide' waiting code state = do
    held <- readTVar waiting
    case [fp | (fp, d) <- Map.toList held, deviceUserCode d == code] of
      [] -> pure False
      fp : _ -> do
        modifyTVar' waiting (Map.adjust (\d -> d{deviceState = state}) fp)
        pure True

newRequestStore :: (MonadIO m) => IO (RequestStore m)
newRequestStore = do
  pushed <- newTVarIO Map.empty
  pure
    RequestStore
      { saveRequest = \fp r ->
          liftIO (atomically (modifyTVar' pushed (Map.insert fp r)))
      , readRequest = \fp t -> liftIO (atomically (look pushed fp t))
      , consumeRequest = \fp t -> liftIO (atomically (take'' pushed fp t))
      }
 where
  look
    :: TVar (Map Fingerprint StoredRequest)
    -> Fingerprint
    -> Instant
    -> STM (Maybe StoredRequest)
  look pushed fp current = do
    held <- readTVar pushed
    pure $ case Map.lookup fp held of
      Just r | not (hasExpired (requestExpiry r) current) -> Just r
      _ -> Nothing

  take''
    :: TVar (Map Fingerprint StoredRequest)
    -> Fingerprint
    -> Instant
    -> STM (Maybe StoredRequest)
  take'' pushed fp current = do
    held <- readTVar pushed
    case Map.lookup fp held of
      Nothing -> pure Nothing
      Just r -> do
        writeTVar pushed (Map.delete fp held)
        pure (if hasExpired (requestExpiry r) current then Nothing else Just r)
