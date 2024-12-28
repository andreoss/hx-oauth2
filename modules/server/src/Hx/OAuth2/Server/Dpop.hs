module Hx.OAuth2.Server.Dpop
  ( Proof (..)
  , ReplayCache (..)
  , newReplayCache
  , checkProof
  ) where

import Control.Concurrent.STM
  ( STM
  , TVar
  , atomically
  , newTVarIO
  , readTVar
  , writeTVar
  )
import Control.Monad.IO.Class (MonadIO (..))
import qualified Data.Aeson.Key as Key
import qualified Data.Aeson.KeyMap as KeyMap
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Aeson (Value (..), decodeStrict)
import Data.Text (Text)
import qualified Data.Text as T
import Hx.OAuth2.Core.Error
  ( ErrorCode (..)
  , OAuthError
  , describe
  , oauthError
  )
import Hx.OAuth2.Core.Time
  ( Instant (..)
  , Lifetimes (..)
  , MonadClock (..)
  , Seconds (..)
  , withinSkew
  )
import Hx.OAuth2.Core.Types (Jti (..))
import Hx.OAuth2.Jose.Base64 (decodeBase64Url)
import Hx.OAuth2.Jose.Sign (verifyWithKey)
import Hx.OAuth2.Jose.Thumbprint (thumbprintOfValue)

data Proof = Proof
  { proofThumbprint :: Text
  , proofIdentifier :: Jti
  }
  deriving stock (Eq, Show)

data ReplayCache m = ReplayCache
  { rememberProof :: Jti -> Instant -> m Bool
  }

newReplayCache :: (MonadIO m) => Seconds -> IO (ReplayCache m)
newReplayCache window = do
  seen <- newTVarIO Map.empty
  pure (ReplayCache (\identifier current -> liftIO (atomically (keep seen identifier current))))
 where
  Seconds width = window
  keep
    :: TVar (Map Jti Instant)
    -> Jti
    -> Instant
    -> STM Bool
  keep seen identifier current@(Instant t) = do
    held <- readTVar seen
    let live = Map.filter (\(Instant at) -> t - at < fromIntegral width) held
    if Map.member identifier live
      then do
        writeTVar seen live
        pure False
      else do
        writeTVar seen (Map.insert identifier current live)
        pure True

checkProof
  :: (MonadClock m)
  => ReplayCache m
  -> Lifetimes
  -> Text
  -> Text
  -> Text
  -> m (Either OAuthError Proof)
checkProof cache lifetimes method target compact = do
  current <- now
  pure' <- pure (parsed current)
  case pure' of
    Left reason -> pure (Left reason)
    Right (identifier, thumbprint) -> do
      fresh <- rememberProof cache identifier current
      pure $
        if fresh
          then Right (Proof thumbprint identifier)
          else Left (refused "the proof was seen before")
 where
  refused detail = describe detail (oauthError InvalidDpopProof)
  parsed current = do
    key <- header compact
    claims <- first' (verifyWithKey key (Just "dpop+jwt") compact)
    thumbprint <- first' (thumbprintOfValue key)
    method' <- claim claims "htm"
    target' <- claim claims "htu"
    identifier <- claim claims "jti"
    issued <- number claims "iat"
    if method' /= method
      then Left (refused "the method does not match")
      else
        if target' /= target
          then Left (refused "the target does not match")
          else
            if not (withinSkew (clockSkew lifetimes) (Instant (fromIntegral issued)) current)
              then Left (refused "the proof is not timely")
              else Right (Jti identifier, thumbprint)
  first' = either (Left . refused) Right
  claim (Object members) name = case KeyMap.lookup (Key.fromText name) members of
    Just (String value) -> Right value
    _ -> Left (refused ("the proof has no " <> name))
  claim _ _ = Left (refused "the proof is not an object")
  number (Object members) name = case KeyMap.lookup (Key.fromText name) members of
    Just (Number value) -> Right (truncate value :: Int)
    _ -> Left (refused ("the proof has no " <> name))
  number _ _ = Left (refused "the proof is not an object")

header :: Text -> Either OAuthError Value
header compact = case T.splitOn "." compact of
  rendered : _ -> case decodeBase64Url rendered of
    Left _ -> Left malformed'
    Right raw -> case decodeStrict raw of
      Just (Object members) -> case KeyMap.lookup "jwk" members of
        Just key -> Right key
        Nothing -> Left malformed'
      _ -> Left malformed'
  _ -> Left malformed'
 where
  malformed' = describe "the proof carries no key" (oauthError InvalidDpopProof)
