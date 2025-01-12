module Hx.OAuth2.Server.Device (
  Began (..),
  begin,
  poll,
  userCodeLetter,
) where

import Data.ByteString qualified as BS
import Data.Maybe (fromMaybe, mapMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word8)
import Hx.OAuth2.Core.Client (
  Client (..),
  GrantType (..),
  allowsGrant,
 )
import Hx.OAuth2.Core.Detail (noDetails)
import Hx.OAuth2.Core.Entropy (MonadEntropy (..))
import Hx.OAuth2.Core.Error (
  ErrorCode (..),
  OAuthError,
  describe,
  oauthError,
 )
import Hx.OAuth2.Core.Request (
  DeviceAuthorizationRequest (..),
  DeviceRequest (..),
 )
import Hx.OAuth2.Core.Scope qualified as Scope
import Hx.OAuth2.Core.Time (
  Lifetimes (..),
  MonadClock (..),
  Seconds,
  expiresAt,
 )
import Hx.OAuth2.Core.Types (
  DeviceCode (..),
  FamilyId (..),
  Sensitive (..),
  UserCode (..),
 )
import Hx.OAuth2.Server.Issue (fingerprintOf, freshSecret)
import Hx.OAuth2.Server.Token (
  Grant (..),
  Issued,
  Vault,
  issue,
 )
import Hx.OAuth2.Store.Ports (
  DevicePoll (..),
  DeviceState (..),
  DeviceStore (..),
  StoredDevice (..),
 )

data Began = Began
  { beganDeviceCode :: DeviceCode
  , beganUserCode :: UserCode
  , beganInterval :: Seconds
  , beganExpiresIn :: Seconds
  }
  deriving stock (Show)

begin
  :: (MonadClock m, MonadEntropy m)
  => DeviceStore m
  -> Lifetimes
  -> Client
  -> DeviceAuthorizationRequest
  -> m (Either OAuthError Began)
begin devices lifetimes client request
  | not (allowsGrant DeviceCodeGrantType client) =
      pure (Left (describe "grant not registered" (oauthError UnauthorizedClient)))
  | not (asked `Scope.isSubsetOf` clientScopes client) =
      pure
        (Left (describe "scope exceeds the registration" (oauthError InvalidScope)))
  | otherwise = do
      current <- now
      secret <- freshSecret
      shown <- userCode
      saveDevice
        devices
        (fingerprintOf secret)
        StoredDevice
          { deviceClient = clientIdentifier client
          , deviceScope = asked
          , deviceResources = beganResources request
          , deviceUserCode = shown
          , deviceState = DevicePending
          , deviceInterval = devicePollInterval lifetimes
          , devicePolledAt = Nothing
          , deviceExpiry = expiresAt current (deviceCodeTtl lifetimes)
          }
      pure
        ( Right
            Began
              { beganDeviceCode = DeviceCode secret
              , beganUserCode = shown
              , beganInterval = devicePollInterval lifetimes
              , beganExpiresIn = deviceCodeTtl lifetimes
              }
        )
 where
  asked = fromMaybe (clientScopes client) (beganScope request)

poll
  :: (MonadClock m, MonadEntropy m)
  => Vault m
  -> DeviceStore m
  -> Lifetimes
  -> Client
  -> DeviceRequest
  -> m (Either OAuthError Issued)
poll vault devices lifetimes client request = do
  current <- now
  outcome <-
    pollDevice devices (fingerprintOf (reveal (polledCode request))) current
  case outcome of
    DeviceWaiting -> pure (Left (fault AuthorizationPending "not yet decided"))
    DevicePollingTooFast -> pure (Left (fault SlowDown "polled too often"))
    DeviceGone -> pure (Left (fault ExpiredToken "the grant ran out"))
    DeviceRefused -> pure (Left (fault AccessDenied "the end user refused"))
    DeviceGranted held
      | deviceClient held /= clientIdentifier client ->
          pure (Left (fault InvalidGrant "the grant is not usable"))
      | otherwise -> case deviceState held of
          DeviceApproved subject -> do
            family <- FamilyId <$> freshSecret
            Right
              <$> issue
                vault
                lifetimes
                current
                Grant
                  { grantFamily = family
                  , grantOwner = deviceClient held
                  , grantActor = Nothing
                  , grantSubject = Just subject
                  , grantScope = deviceScope held
                  , grantResources = deviceResources held
                  , grantDetails = noDetails
                  , grantContext = Nothing
                  , grantAuthenticatedAt = Nothing
                  , grantRenewable = allowsGrant RefreshTokenGrantType client
                  , grantConfirmation = Nothing
                  }
          _ -> pure (Left (fault InvalidGrant "the grant is not usable"))
 where
  fault code detail = describe detail (oauthError code)

userCode :: (MonadEntropy m) => m UserCode
userCode = do
  shown <- T.pack <$> drawnLetters userCodeLetters
  pure (UserCode (T.take 4 shown <> "-" <> T.drop 4 shown))

drawnLetters :: (MonadEntropy m) => Int -> m [Char]
drawnLetters wanted
  | wanted <= 0 = pure []
  | otherwise = do
      kept <- mapMaybe userCodeLetter . BS.unpack <$> entropy wanted
      (take wanted kept <>) <$> drawnLetters (wanted - length kept)

userCodeLetter :: Word8 -> Maybe Char
userCodeLetter b
  | drawn < evenly = Just (T.index alphabet (drawn `mod` T.length alphabet))
  | otherwise = Nothing
 where
  drawn = fromIntegral b

evenly :: Int
evenly = 256 - (256 `mod` T.length alphabet)

userCodeLetters :: Int
userCodeLetters = 8

alphabet :: Text
alphabet = "BCDFGHJKLMNPQRSTVWXZ"
