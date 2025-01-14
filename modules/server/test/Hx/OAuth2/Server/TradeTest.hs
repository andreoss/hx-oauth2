module Hx.OAuth2.Server.TradeTest (tests) where

import Control.Monad (void)
import Control.Monad.IO.Class (liftIO)
import Hx.OAuth2.Core.Client (Client (..), GrantType (..))
import Hx.OAuth2.Core.Error (ErrorCode (..), OAuthError (..))
import Hx.OAuth2.Core.Request (
  AuthorizationCodeRequest (..),
  ExchangeRequest (..),
 )
import Hx.OAuth2.Core.Scope qualified as Scope
import Hx.OAuth2.Core.Time (Instant (..), defaultLifetimes)
import Hx.OAuth2.Core.Types (
  AccessToken (..),
  ClientId (..),
  Sensitive (..),
 )
import Hx.OAuth2.Server.Authorize (Granted (..), authorize)
import Hx.OAuth2.Server.Fake (Fake, runFake)
import Hx.OAuth2.Server.Fixture (
  agreeable,
  authorizationRequest,
  confidential,
  exchangeRequest,
  vaultOf,
 )
import Hx.OAuth2.Server.Issue (fingerprintOf)
import Hx.OAuth2.Server.Token
import Hx.OAuth2.Server.Trade (trade)
import Hx.OAuth2.Store.Memory (
  newClientStore,
  newCodeStore,
  newRefreshStore,
  newTokenStore,
 )
import Hx.OAuth2.Store.Ports (StoredToken (..), TokenStore (..))
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertFailure, testCase, (@?=))

broker :: Client
broker =
  confidential
    { clientIdentifier = ClientId "broker"
    , clientGrants = [TokenExchangeGrantType]
    }

holding :: (Issued -> Vault Fake -> Fake a) -> IO a
holding rest = do
  clients <- newClientStore [confidential, broker]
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

trading :: Issued -> ExchangeRequest
trading issued =
  ExchangeRequest
    { exchangedSubjectToken = issuedAccessToken issued
    , exchangedActorToken = Nothing
    , exchangedAudience = []
    , exchangedTargets = []
    , exchangedAskedScope = Nothing
    }

tests :: TestTree
tests =
  testGroup
    "exchange of tokens"
    [ tradesForAToken
    , namesTheIssuedKind
    , keepsTheSubject
    , narrowsTheScope
    , refusesAWiderScope
    , refusesAnUnknownSubject
    , refusesAnUnknownActor
    , recordsTheActor
    , issuesNothingToRenewWith
    ]

tradesForAToken :: TestTree
tradesForAToken = testCase "a held token is traded" $ do
  r <-
    holding (\issued vault -> trade vault defaultLifetimes broker (trading issued))
  void r @?= Right ()

namesTheIssuedKind :: TestTree
namesTheIssuedKind = testCase "the kind issued is named" $ do
  r <-
    holding (\issued vault -> trade vault defaultLifetimes broker (trading issued))
  fmap issuedKind r
    @?= Right (Just "urn:ietf:params:oauth:token-type:access_token")

keepsTheSubject :: TestTree
keepsTheSubject = testCase "the end user is carried over" $ do
  r <- holding $ \issued vault -> do
    traded <- trade vault defaultLifetimes broker (trading issued)
    case traded of
      Left _ -> pure Nothing
      Right got ->
        fmap tokenSubject
          <$> findToken
            (vaultTokens vault)
            (fingerprintOf (reveal (issuedAccessToken got)))
            (Instant 1000)
  r @?= Just (Just "alice")

narrowsTheScope :: TestTree
narrowsTheScope = testCase "a narrower scope is granted" $ do
  r <- holding $ \issued vault ->
    trade
      vault
      defaultLifetimes
      broker
      (trading issued){exchangedAskedScope = Just Scope.empty}
  fmap (Scope.renderScopes . issuedScope) r @?= Right ""

refusesAWiderScope :: TestTree
refusesAWiderScope = testCase "a wider scope is refused" $ do
  r <- holding $ \issued vault ->
    trade
      vault
      defaultLifetimes
      broker
      (trading issued){exchangedAskedScope = Just (Scope.fromList ["write"])}
  fmap errorCode (asError r) @?= Just InvalidScope

refusesAnUnknownSubject :: TestTree
refusesAnUnknownSubject = testCase "an unknown subject token is refused" $ do
  r <- holding $ \issued vault ->
    trade
      vault
      defaultLifetimes
      broker
      (trading issued){exchangedSubjectToken = AccessToken "nothing"}
  fmap errorCode (asError r) @?= Just InvalidGrant

refusesAnUnknownActor :: TestTree
refusesAnUnknownActor = testCase "an unknown actor token is refused" $ do
  r <- holding $ \issued vault ->
    trade
      vault
      defaultLifetimes
      broker
      (trading issued){exchangedActorToken = Just (AccessToken "nothing")}
  fmap errorCode (asError r) @?= Just InvalidGrant

recordsTheActor :: TestTree
recordsTheActor = testCase "the acting party is recorded" $ do
  r <- holding $ \issued vault -> do
    traded <-
      trade
        vault
        defaultLifetimes
        broker
        (trading issued)
          { exchangedActorToken = Just (issuedAccessToken issued)
          }
    case traded of
      Left _ -> pure Nothing
      Right got ->
        fmap tokenActor
          <$> findToken
            (vaultTokens vault)
            (fingerprintOf (reveal (issuedAccessToken got)))
            (Instant 1000)
  r @?= Just (Just (ClientId "web"))

issuesNothingToRenewWith :: TestTree
issuesNothingToRenewWith = testCase "a traded token has no renewal" $ do
  r <-
    holding (\issued vault -> trade vault defaultLifetimes broker (trading issued))
  fmap (void . issuedRefreshToken) r @?= Right Nothing

asError :: Either OAuthError a -> Maybe OAuthError
asError = either Just (const Nothing)
