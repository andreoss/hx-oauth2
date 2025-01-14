module Hx.OAuth2.Server.InspectTest (tests) where

import Control.Monad.IO.Class (liftIO)
import Hx.OAuth2.Core.Request (
  AuthorizationCodeRequest (..),
  TokenHint (..),
  TokenPresentation (..),
 )
import Hx.OAuth2.Core.Scope qualified as Scope
import Hx.OAuth2.Core.Time (Instant (..), defaultLifetimes)
import Hx.OAuth2.Core.Types (ClientId (..), Sensitive (..))
import Hx.OAuth2.Server.Authorize (Granted (..), authorize)
import Hx.OAuth2.Server.Fake (Fake, runFake)
import Hx.OAuth2.Server.Fixture (
  agreeable,
  authorizationRequest,
  codeOnly,
  confidential,
  exchangeRequest,
  vaultOf,
 )
import Hx.OAuth2.Server.Inspect
import Hx.OAuth2.Server.Token
import Hx.OAuth2.Store.Memory (
  newClientStore,
  newCodeStore,
  newRefreshStore,
  newTokenStore,
 )
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertFailure, testCase, (@?=))

holding :: (Issued -> Vault Fake -> Fake a) -> IO a
holding rest = do
  clients <- newClientStore [confidential, codeOnly]
  codes <- newCodeStore
  tokens <- newTokenStore
  refresh <- newRefreshStore
  let vault = vaultOf codes tokens refresh
  runFake (Instant 1000) $ do
    outcome <-
      authorize clients codes agreeable defaultLifetimes (pure True) $
        authorizationRequest (ClientId "web") "read"
    case outcome of
      Left _ -> liftIO (assertFailure "the grant was refused")
      Right g -> do
        issued <-
          exchange vault defaultLifetimes confidential Nothing $
            (exchangeRequest (grantedCode g)){exchangedClient = Nothing}
        case issued of
          Left _ -> liftIO (assertFailure "the exchange was refused")
          Right i -> rest i vault

presenting :: Issued -> TokenPresentation
presenting issued =
  TokenPresentation (reveal (issuedAccessToken issued)) (Just AccessTokenHint)

presentingRenewal :: Issued -> TokenPresentation
presentingRenewal issued =
  TokenPresentation
    (maybe "" reveal (issuedRefreshToken issued))
    (Just RefreshTokenHint)

tests :: TestTree
tests =
  testGroup
    "inspection"
    [ testGroup
        "introspect"
        [ tellsAboutOurToken
        , namesTheSubject
        , namesTheScope
        , saysNothingAboutAnother
        , saysNothingAboutTheUnknown
        , tellsAboutOurRenewal
        ]
    , testGroup
        "revoke"
        [ withdrawsOurToken
        , withdrawsTheLineage
        , acceptsTheUnknown
        , refusesAnother
        ]
    ]

tellsAboutOurToken :: TestTree
tellsAboutOurToken = testCase "our own token is active" $ do
  seen <-
    holding (\issued vault -> introspect vault confidential (presenting issued))
  inspectedActive seen @?= True

namesTheSubject :: TestTree
namesTheSubject = testCase "the end user is named" $ do
  seen <-
    holding (\issued vault -> introspect vault confidential (presenting issued))
  inspectedSubject seen @?= Just "alice"

namesTheScope :: TestTree
namesTheScope = testCase "the granted scope is named" $ do
  seen <-
    holding (\issued vault -> introspect vault confidential (presenting issued))
  fmap Scope.renderScopes (inspectedScope seen) @?= Just "read"

saysNothingAboutAnother :: TestTree
saysNothingAboutAnother = testCase "another client learns nothing" $ do
  seen <- holding (\issued vault -> introspect vault codeOnly (presenting issued))
  seen @?= inactive

saysNothingAboutTheUnknown :: TestTree
saysNothingAboutTheUnknown = testCase "an unknown credential is inactive" $ do
  seen <-
    holding
      ( \_ vault ->
          introspect vault confidential (TokenPresentation "nothing" Nothing)
      )
  seen @?= inactive

tellsAboutOurRenewal :: TestTree
tellsAboutOurRenewal = testCase "a renewal token names its kind" $ do
  seen <-
    holding
      (\issued vault -> introspect vault confidential (presentingRenewal issued))
  (inspectedActive seen, inspectedKind seen) @?= (True, Just "refresh_token")

withdrawsOurToken :: TestTree
withdrawsOurToken = testCase "a withdrawn token is inactive" $ do
  seen <- holding $ \issued vault -> do
    _ <- revoke vault confidential (presenting issued)
    introspect vault confidential (presenting issued)
  seen @?= inactive

withdrawsTheLineage :: TestTree
withdrawsTheLineage = testCase "withdrawing a renewal takes its tokens" $ do
  seen <- holding $ \issued vault -> do
    _ <- revoke vault confidential (presentingRenewal issued)
    introspect vault confidential (presenting issued)
  seen @?= inactive

acceptsTheUnknown :: TestTree
acceptsTheUnknown = testCase "withdrawing the unknown is no error" $ do
  outcome <-
    holding
      ( \_ vault ->
          revoke vault confidential (TokenPresentation "nothing" Nothing)
      )
  outcome @?= Right ()

refusesAnother :: TestTree
refusesAnother = testCase "another client may not withdraw it" $ do
  outcome <- holding $ \issued vault -> do
    asked <- revoke vault codeOnly (presenting issued)
    seen <- introspect vault confidential (presenting issued)
    pure (asked, inspectedActive seen)
  outcome @?= (Right (), True)
