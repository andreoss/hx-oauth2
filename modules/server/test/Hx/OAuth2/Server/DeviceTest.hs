module Hx.OAuth2.Server.DeviceTest (tests) where

import Control.Monad.IO.Class (liftIO)
import Data.List (group, nub, sort)
import Data.Maybe (mapMaybe)
import Data.Text qualified as T
import Hx.OAuth2.Core.Client (Client (..), GrantType (..))
import Hx.OAuth2.Core.Error (ErrorCode (..), OAuthError (..))
import Hx.OAuth2.Core.Request (
  DeviceAuthorizationRequest (..),
  DeviceRequest (..),
 )
import Hx.OAuth2.Core.Scope qualified as Scope
import Hx.OAuth2.Core.Time (Instant (..), defaultLifetimes)
import Hx.OAuth2.Core.Types (
  UserCode (..),
 )
import Hx.OAuth2.Server.Device
import Hx.OAuth2.Server.Fake (Fake, runFake, setNow)
import Hx.OAuth2.Server.Fixture (codeOnly, confidential, vaultOf)
import Hx.OAuth2.Server.Token (Issued (..), Vault (..))
import Hx.OAuth2.Store.Memory (
  newCodeStore,
  newDeviceStore,
  newRefreshStore,
  newTokenStore,
 )
import Hx.OAuth2.Store.Ports (DeviceState (..), DeviceStore (..))
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertFailure, testCase, (@?=))

capable :: Client
capable =
  confidential
    { clientGrants =
        [AuthorizationCodeGrantType, DeviceCodeGrantType, RefreshTokenGrantType]
    }

begun :: (Began -> DeviceStore Fake -> Vault Fake -> Fake a) -> IO a
begun rest = do
  codes <- newCodeStore
  tokens <- newTokenStore
  refresh <- newRefreshStore
  devices <- newDeviceStore
  let vault = vaultOf codes tokens refresh
  runFake (Instant 1000) $ do
    outcome <-
      begin devices defaultLifetimes capable $
        DeviceAuthorizationRequest (Just (Scope.fromList ["read"])) []
    case outcome of
      Left _ -> liftIO (assertFailure "the grant was refused")
      Right b -> rest b devices vault

polling :: Began -> DeviceRequest
polling b = DeviceRequest (beganDeviceCode b) Nothing

tests :: TestTree
tests =
  testGroup
    "device grant"
    [ showsAUserCode
    , waitsWhileUndecided
    , asksToSlowDown
    , issuesOnceApproved
    , refusesOnceDenied
    , refusesWhenItRanOut
    , refusesAnotherClient
    , refusesAnUnregisteredGrant
    , drawsEveryLetterAlike
    ]

drawsEveryLetterAlike :: TestTree
drawsEveryLetterAlike = testCase "every letter of a user code is drawn alike" $ do
  let drawn = mapMaybe userCodeLetter [minBound .. maxBound]
      counts = map length (group (sort drawn))
  length (nub counts) @?= 1
  length (nub drawn) @?= 20
  (256 - length drawn) @?= 256 `mod` 20

showsAUserCode :: TestTree
showsAUserCode = testCase "the device is given a code to show" $ do
  shown <- begun (\b _ _ -> pure (beganUserCode b))
  case shown of
    UserCode code -> (T.length code, T.index code 4) @?= (9, '-')

waitsWhileUndecided :: TestTree
waitsWhileUndecided = testCase "an undecided grant is still pending" $ do
  r <-
    begun
      (\b devices vault -> poll vault devices defaultLifetimes capable (polling b))
  fmap errorCode (asError r) @?= Just AuthorizationPending

asksToSlowDown :: TestTree
asksToSlowDown = testCase "polling too often is told to slow down" $ do
  r <- begun $ \b devices vault -> do
    _ <- poll vault devices defaultLifetimes capable (polling b)
    poll vault devices defaultLifetimes capable (polling b)
  fmap errorCode (asError r) @?= Just SlowDown

issuesOnceApproved :: TestTree
issuesOnceApproved = testCase "an approved grant becomes a token" $ do
  r <- begun $ \b devices vault -> do
    _ <- decideDevice devices (beganUserCode b) (DeviceApproved "alice")
    poll vault devices defaultLifetimes capable (polling b)
  fmap (Scope.renderScopes . issuedScope) r @?= Right "read"

refusesOnceDenied :: TestTree
refusesOnceDenied = testCase "a refused grant is refused" $ do
  r <- begun $ \b devices vault -> do
    _ <- decideDevice devices (beganUserCode b) DeviceDenied
    poll vault devices defaultLifetimes capable (polling b)
  fmap errorCode (asError r) @?= Just AccessDenied

refusesWhenItRanOut :: TestTree
refusesWhenItRanOut = testCase "a grant past its deadline is refused" $ do
  r <- begun $ \b devices vault -> do
    setNow (Instant 99999)
    poll vault devices defaultLifetimes capable (polling b)
  fmap errorCode (asError r) @?= Just ExpiredToken

refusesAnotherClient :: TestTree
refusesAnotherClient = testCase "another client may not poll it" $ do
  r <- begun $ \b devices vault -> do
    _ <- decideDevice devices (beganUserCode b) (DeviceApproved "alice")
    poll vault devices defaultLifetimes codeOnly (polling b)
  fmap errorCode (asError r) @?= Just InvalidGrant

refusesAnUnregisteredGrant :: TestTree
refusesAnUnregisteredGrant = testCase "a client not registered may not begin" $ do
  devices <- newDeviceStore
  r <-
    runFake (Instant 1000) $
      begin devices defaultLifetimes confidential $
        DeviceAuthorizationRequest Nothing []
  fmap errorCode (asError r) @?= Just UnauthorizedClient

asError :: Either OAuthError a -> Maybe OAuthError
asError = either Just (const Nothing)
