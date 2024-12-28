module Hx.OAuth2.Server.ClientAuthTest (tests) where

import Hx.OAuth2.Core.Client (clientIdentifier)
import Hx.OAuth2.Core.Error (ErrorCode (..), OAuthError (..))
import Hx.OAuth2.Core.Types (ClientId (..), ClientSecret (..))
import Hx.OAuth2.Server.ClientAuth
import Hx.OAuth2.Core.Time (Instant (..))
import Hx.OAuth2.Server.Dpop (newReplayCache)
import Hx.OAuth2.Server.Fake (runFake)
import Hx.OAuth2.Server.Fixture
  ( confidential
  , publicClient
  , secret
  , testIssuer
  )
import Hx.OAuth2.Store.Memory (newClientStore)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase, (@?=))

accepted :: Presented -> IO (Either OAuthError ClientId)
accepted presented = do
  store <- newClientStore [confidential, publicClient]
  cache <- newReplayCache 300
  runFake (Instant 1000) $
    fmap clientIdentifier <$> authenticate store cache testIssuer presented

refusal :: Presented -> IO (Maybe OAuthError)
refusal = fmap (either Just (const Nothing)) . accepted

tests :: TestTree
tests =
  testGroup
    "client authentication"
    [ acceptsRegisteredSecret
    , refusesWrongSecret
    , refusesUnknownClient
    , refusesOtherMechanism
    , acceptsPublicClient
    , refusesSecretFromPublicClient
    , refusesPublicFromConfidential
    , saysNothingAboutTheCause
    ]

acceptsRegisteredSecret :: TestTree
acceptsRegisteredSecret = testCase "the registered secret is accepted" $ do
  r <- accepted (PresentedBasic (ClientId "web") secret)
  r @?= Right (ClientId "web")

refusesWrongSecret :: TestTree
refusesWrongSecret = testCase "another secret is refused" $ do
  r <- refusal (PresentedBasic (ClientId "web") (ClientSecret "wrong"))
  fmap errorCode r @?= Just InvalidClient

refusesUnknownClient :: TestTree
refusesUnknownClient = testCase "an unknown client is refused" $ do
  r <- refusal (PresentedBasic (ClientId "ghost") secret)
  fmap errorCode r @?= Just InvalidClient

refusesOtherMechanism :: TestTree
refusesOtherMechanism = testCase "a mechanism not registered is refused" $ do
  r <- refusal (PresentedPost (ClientId "web") secret)
  fmap errorCode r @?= Just InvalidClient

acceptsPublicClient :: TestTree
acceptsPublicClient = testCase "a public client needs no credential" $ do
  r <- accepted (PresentedNone (ClientId "app"))
  r @?= Right (ClientId "app")

refusesSecretFromPublicClient :: TestTree
refusesSecretFromPublicClient =
  testCase "a public client may not present one" $ do
    r <- refusal (PresentedBasic (ClientId "app") secret)
    fmap errorCode r @?= Just InvalidClient

refusesPublicFromConfidential :: TestTree
refusesPublicFromConfidential =
  testCase "a confidential client must present one" $ do
    r <- refusal (PresentedNone (ClientId "web"))
    fmap errorCode r @?= Just InvalidClient

saysNothingAboutTheCause :: TestTree
saysNothingAboutTheCause = testCase "every refusal reads the same" $ do
  unknown <- refusal (PresentedBasic (ClientId "ghost") secret)
  wrong <- refusal (PresentedBasic (ClientId "web") (ClientSecret "wrong"))
  mechanism <- refusal (PresentedPost (ClientId "web") secret)
  [wrong, mechanism] @?= [unknown, unknown]
