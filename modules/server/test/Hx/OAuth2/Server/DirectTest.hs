module Hx.OAuth2.Server.DirectTest (tests) where

import Hx.OAuth2.Core.Client (Client (..), lifetimesFor)
import Hx.OAuth2.Core.Error (ErrorCode (..), OAuthError (..))
import Hx.OAuth2.Core.Request (DirectRequest (..))
import qualified Hx.OAuth2.Core.Scope as Scope
import Hx.OAuth2.Core.Time
  ( Instant (..)
  , Lifetimes (..)
  , Seconds (..)
  , defaultLifetimes
  )
import Hx.OAuth2.Server.Fake (runFake)
import Hx.OAuth2.Server.Fixture (confidential, publicClient, vaultOf)
import Hx.OAuth2.Server.Token
import Hx.OAuth2.Store.Memory
  ( newCodeStore
  , newRefreshStore
  , newTokenStore
  )
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase, (@?=))

asking :: Client -> DirectRequest -> IO (Either OAuthError Issued)
asking client request = do
  codes <- newCodeStore
  tokens <- newTokenStore
  refresh <- newRefreshStore
  runFake (Instant 1000) $
    grantDirectly
      (vaultOf codes tokens refresh)
      (lifetimesFor defaultLifetimes client)
      client
      request
      :: IO (Either OAuthError Issued)

plain :: DirectRequest
plain = DirectRequest Nothing []

tests :: TestTree
tests =
  testGroup
    "direct grant"
    [ issuesAToken
    , takesTheRegisteredScope
    , narrowsToWhatIsAsked
    , refusesAWiderScope
    , refusesAPublicClient
    , issuesNothingToRenewWith
    , carriesNoEndUser
    , usesTheClientsOwnSpans
    , fallsBackToTheServerSpans
    ]

issuesAToken :: TestTree
issuesAToken = testCase "a confidential client is granted" $ do
  r <- asking confidential plain
  fmap (const ()) r @?= Right ()

takesTheRegisteredScope :: TestTree
takesTheRegisteredScope = testCase "an absent scope takes the registration" $ do
  r <- asking confidential plain
  fmap (Scope.renderScopes . issuedScope) r @?= Right "read write"

narrowsToWhatIsAsked :: TestTree
narrowsToWhatIsAsked = testCase "a narrower scope is granted" $ do
  r <- asking confidential plain{directScope = Just (Scope.fromList ["read"])}
  fmap (Scope.renderScopes . issuedScope) r @?= Right "read"

refusesAWiderScope :: TestTree
refusesAWiderScope = testCase "a wider scope is refused" $ do
  r <- asking confidential plain{directScope = Just (Scope.fromList ["admin"])}
  fmap errorCode (either Just (const Nothing) r) @?= Just InvalidScope

refusesAPublicClient :: TestTree
refusesAPublicClient = testCase "a public client may not ask" $ do
  r <- asking publicClient plain
  fmap errorCode (either Just (const Nothing) r) @?= Just UnauthorizedClient

issuesNothingToRenewWith :: TestTree
issuesNothingToRenewWith = testCase "no renewal credential is issued" $ do
  r <- asking confidential plain
  fmap (fmap (const ()) . issuedRefreshToken) r @?= Right Nothing

carriesNoEndUser :: TestTree
carriesNoEndUser = testCase "the grant names no end user" $ do
  r <- asking confidential plain
  fmap (Scope.isEmpty . issuedScope) r @?= Right False

usesTheClientsOwnSpans :: TestTree
usesTheClientsOwnSpans = testCase "a client's own spans are used" $ do
  r <- asking brief plain
  fmap issuedExpiresIn r @?= Right (Seconds 30)
 where
  brief =
    confidential
      { clientLifetimes = Just defaultLifetimes{accessTokenTtl = Seconds 30}
      }

fallsBackToTheServerSpans :: TestTree
fallsBackToTheServerSpans = testCase "a client without its own takes ours" $ do
  r <- asking confidential plain
  fmap issuedExpiresIn r @?= Right (accessTokenTtl defaultLifetimes)
