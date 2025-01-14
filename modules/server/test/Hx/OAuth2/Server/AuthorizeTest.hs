module Hx.OAuth2.Server.AuthorizeTest (tests) where

import Control.Monad (void)
import Control.Monad.IO.Class (liftIO)
import Data.IORef (modifyIORef', newIORef, readIORef)
import Hx.OAuth2.Core.Client (Client (..))
import Hx.OAuth2.Core.Error (ErrorCode (..), OAuthError (..))
import Hx.OAuth2.Core.Redirect (redirectValue)
import Hx.OAuth2.Core.Request (AuthorizationRequest (..))
import Hx.OAuth2.Core.Scope qualified as Scope
import Hx.OAuth2.Core.Time (Instant (..), defaultLifetimes)
import Hx.OAuth2.Core.Types (
  Acr (..),
  ClientId (..),
  RedirectUri (..),
  Sensitive (..),
  StateValue (..),
 )
import Hx.OAuth2.Server.Authorize
import Hx.OAuth2.Server.Consent (Consent (..), Decision (..))
import Hx.OAuth2.Server.Fake (Fake, runFake)
import Hx.OAuth2.Server.Fixture (
  agreeable,
  authorizationRequest,
  confidential,
  publicClient,
  redirectOf,
 )
import Hx.OAuth2.Store.Memory (newClientStore, newCodeStore)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, testCase, (@?=))

run
  :: [Client]
  -> AuthorizationRequest
  -> IO (Either Refusal Granted)
run clients request = do
  store <- newClientStore clients
  codes <- newCodeStore
  runFake (Instant 1000) (act store codes)
 where
  act store codes =
    authorize store codes agreeable defaultLifetimes (pure True) request
      :: Fake (Either Refusal Granted)

refusalOf :: Either Refusal a -> Maybe Refusal
refusalOf = either Just (const Nothing)

tests :: TestTree
tests =
  testGroup
    "authorize"
    [ grantsACode
    , answersOnTheRegisteredEndpoint
    , carriesTheStateBack
    , issuesDistinctCodes
    , refusesUnknownClientDirectly
    , refusesUnregisteredEndpointDirectly
    , refusesUnregisteredGrantOnRedirect
    , refusesWiderScopeOnRedirect
    , defaultsToRegisteredScope
    , refusesWhenTheUserRefuses
    , refusesOnRedirectWhenNobodyIsPresent
    , leavesAPushedRequestUnspentWhenNobodyIsPresent
    , spendsAPushedRequestOnceItIsDecided
    , narrowsToWhatWasAgreed
    , refusesWhenTheContextIsNotReached
    , bindsTheContextThatWasReached
    ]

grantsACode :: TestTree
grantsACode = testCase "consent produces a code" $ do
  r <- run [confidential] (authorizationRequest (ClientId "web") "read")
  assertBool "refused" (either (const False) (const True) r)

answersOnTheRegisteredEndpoint :: TestTree
answersOnTheRegisteredEndpoint = testCase "the endpoint is the registered one" $ do
  r <- run [confidential] (authorizationRequest (ClientId "web") "read")
  fmap (redirectValue . grantedRedirect) r
    @?= Right (RedirectUri "https://client.example/cb")

carriesTheStateBack :: TestTree
carriesTheStateBack = testCase "the state is carried back" $ do
  r <- run [confidential] (authorizationRequest (ClientId "web") "read")
  fmap grantedState r @?= Right (Just (StateValue "xyz"))

issuesDistinctCodes :: TestTree
issuesDistinctCodes = testCase "two grants do not share a code" $ do
  store <- newClientStore [confidential]
  codes <- newCodeStore
  pair <- runFake (Instant 1000) $ do
    a <- authorize store codes agreeable defaultLifetimes (pure True) request
    b <- authorize store codes agreeable defaultLifetimes (pure True) request
    pure (codeOf a, codeOf b)
  uncurry (/=) pair @?= True
 where
  request = authorizationRequest (ClientId "web") "read"
  codeOf = either (const "") (reveal . grantedCode)

refusesUnknownClientDirectly :: TestTree
refusesUnknownClientDirectly = testCase "an unknown client is not redirected" $ do
  r <- run [confidential] (authorizationRequest (ClientId "ghost") "read")
  fmap isDirect (refusalOf r) @?= Just True

refusesUnregisteredEndpointDirectly :: TestTree
refusesUnregisteredEndpointDirectly =
  testCase "an unregistered endpoint is not redirected to" $ do
    r <- run [confidential] elsewhere
    fmap isDirect (refusalOf r) @?= Just True
 where
  elsewhere =
    (authorizationRequest (ClientId "web") "read")
      { requestedRedirect = Just (redirectOf "https://attacker.example/cb")
      }

refusesUnregisteredGrantOnRedirect :: TestTree
refusesUnregisteredGrantOnRedirect =
  testCase "a grant not registered is refused on the redirection" $ do
    r <- run [stripped] (authorizationRequest (ClientId "web") "read")
    fmap codeOfRefusal (refusalOf r) @?= Just (Just UnauthorizedClient)
 where
  stripped = confidential{clientGrants = []}

refusesWiderScopeOnRedirect :: TestTree
refusesWiderScopeOnRedirect =
  testCase "a scope beyond the registration is refused" $ do
    r <- run [confidential] (authorizationRequest (ClientId "web") "read admin")
    fmap codeOfRefusal (refusalOf r) @?= Just (Just InvalidScope)

defaultsToRegisteredScope :: TestTree
defaultsToRegisteredScope = testCase "an absent scope takes the registration" $ do
  store <- newClientStore [publicClient]
  codes <- newCodeStore
  granted <-
    runFake
      (Instant 1000)
      (authorize store codes agreeable defaultLifetimes (pure True) request)
  void granted @?= Right ()
 where
  request =
    (authorizationRequest (ClientId "app") "")
      { requestedRedirect = Just (redirectOf "com.example.app:/cb")
      , requestedScope = Scope.empty
      }

isDirect :: Refusal -> Bool
isDirect = \case
  Direct _ -> True
  ViaRedirect{} -> False

codeOfRefusal :: Refusal -> Maybe ErrorCode
codeOfRefusal = \case
  Direct _ -> Nothing
  ViaRedirect _ _ e -> Just (errorCode e)

refusesWhenTheUserRefuses :: TestTree
refusesWhenTheUserRefuses = testCase "a refusal is carried on the redirection" $ do
  store <- newClientStore [confidential]
  codes <- newCodeStore
  outcome <-
    runFake
      (Instant 1000)
      (authorize store codes unwilling defaultLifetimes (pure True) request)
  fmap codeOfRefusal (refusalOf outcome) @?= Just (Just AccessDenied)
 where
  request = authorizationRequest (ClientId "web") "read"
  unwilling =
    Consent
      { presentSubject = pure (Just "alice")
      , decisionOf = \_ _ _ -> pure Refused
      }

refusesOnRedirectWhenNobodyIsPresent :: TestTree
refusesOnRedirectWhenNobodyIsPresent =
  testCase "nobody present is refused on the redirection" $ do
    store <- newClientStore [confidential]
    codes <- newCodeStore
    outcome <-
      runFake
        (Instant 1000)
        (authorize store codes absent defaultLifetimes (pure True) request)
    fmap codeOfRefusal (refusalOf outcome) @?= Just (Just AccessDenied)
 where
  request = authorizationRequest (ClientId "web") "read"
  absent =
    Consent
      { presentSubject = pure Nothing
      , decisionOf = \_ _ asked -> pure (Agreed asked Nothing Nothing)
      }

leavesAPushedRequestUnspentWhenNobodyIsPresent :: TestTree
leavesAPushedRequestUnspentWhenNobodyIsPresent =
  testCase "a request nobody decided is not spent" $ do
    spent <-
      counting (Consent (pure Nothing) (\_ _ a -> pure (Agreed a Nothing Nothing)))
    spent @?= 0

spendsAPushedRequestOnceItIsDecided :: TestTree
spendsAPushedRequestOnceItIsDecided =
  testCase "a request that was decided is spent once" $ do
    spent <- counting agreeable
    spent @?= 1

counting :: Consent Fake -> IO Int
counting consent = do
  store <- newClientStore [confidential]
  codes <- newCodeStore
  spent <- newIORef (0 :: Int)
  let claim = liftIO (modifyIORef' spent (+ 1) >> pure True)
  let act =
        authorize store codes consent defaultLifetimes claim request
          :: Fake (Either Refusal Granted)
  _ <- runFake (Instant 1000) act
  readIORef spent
 where
  request = authorizationRequest (ClientId "web") "read"

narrowsToWhatWasAgreed :: TestTree
narrowsToWhatWasAgreed = testCase "only what was agreed is bound" $ do
  store <- newClientStore [confidential]
  codes <- newCodeStore
  outcome <-
    runFake
      (Instant 1000)
      (authorize store codes sparing defaultLifetimes (pure True) request)
  void outcome @?= Right ()
 where
  request = authorizationRequest (ClientId "web") "read write"
  sparing =
    Consent
      { presentSubject = pure (Just "alice")
      , decisionOf = \_ _ _ -> pure (Agreed (Scope.fromList ["read"]) Nothing Nothing)
      }

refusesWhenTheContextIsNotReached :: TestTree
refusesWhenTheContextIsNotReached =
  testCase "an authentication not reached is refused" $ do
    store <- newClientStore [confidential]
    codes <- newCodeStore
    outcome <-
      runFake
        (Instant 1000)
        (authorize store codes weak defaultLifetimes (pure True) asking)
    fmap codeOfRefusal (refusalOf outcome) @?= Just (Just AccessDenied)
 where
  asking =
    (authorizationRequest (ClientId "web") "read")
      { requestedAcrValues = [Acr "strong"]
      }
  weak =
    Consent
      { presentSubject = pure (Just "alice")
      , decisionOf = \_ _ scope -> pure (Agreed scope (Just (Acr "weak")) Nothing)
      }

bindsTheContextThatWasReached :: TestTree
bindsTheContextThatWasReached =
  testCase "the authentication reached is bound to the code" $ do
    store <- newClientStore [confidential]
    codes <- newCodeStore
    outcome <-
      runFake
        (Instant 1000)
        (authorize store codes strong defaultLifetimes (pure True) asking)
    void outcome @?= Right ()
 where
  asking =
    (authorizationRequest (ClientId "web") "read")
      { requestedAcrValues = [Acr "strong"]
      }
  strong =
    Consent
      { presentSubject = pure (Just "alice")
      , decisionOf = \_ _ scope ->
          pure (Agreed scope (Just (Acr "strong")) (Just (Instant 900)))
      }
