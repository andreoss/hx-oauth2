module Hx.OAuth2.Server.TokenTest (tests) where

import Control.Monad (void)
import Control.Monad.IO.Class (liftIO)
import Data.Text qualified as T
import Hx.OAuth2.Core.Client (Client (..))
import Hx.OAuth2.Core.Error (ErrorCode (..), OAuthError (..))
import Hx.OAuth2.Core.Request (AuthorizationCodeRequest (..))
import Hx.OAuth2.Core.Scope qualified as Scope
import Hx.OAuth2.Core.Time (Instant (..), defaultLifetimes)
import Hx.OAuth2.Core.Types (
  AuthorizationCode (..),
  CodeVerifier (..),
  RedirectUri (..),
  Sensitive (..),
 )
import Hx.OAuth2.Server.Authorize (Granted (..), authorize)
import Hx.OAuth2.Server.Fake (Fake, runFake, setNow)
import Hx.OAuth2.Server.Fixture (
  agreeable,
  authorizationRequest,
  confidential,
  exchangeRequest,
  publicClient,
  vaultOf,
 )
import Hx.OAuth2.Server.Issue (fingerprintOf)
import Hx.OAuth2.Server.Token
import Hx.OAuth2.Store.Memory (
  newClientStore,
  newCodeStore,
  newRefreshStore,
  newTokenStore,
 )
import Hx.OAuth2.Store.Ports (findToken)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertFailure, testCase, (@?=))

type Flow a = Vault Fake -> Fake a

flow :: (Granted -> Flow a) -> IO a
flow rest = do
  clients <- newClientStore [confidential, publicClient]
  codes <- newCodeStore
  tokens <- newTokenStore
  refresh <- newRefreshStore
  let vault = vaultOf codes tokens refresh
  runFake (Instant 1000) $ do
    granted <-
      authorize clients codes agreeable defaultLifetimes (pure True) $
        authorizationRequest (clientIdentifier confidential) "read"
    case granted of
      Left _ -> liftIO (assertFailure "the grant was refused")
      Right g -> rest g vault

exchangeWith
  :: Client
  -> (AuthorizationCodeRequest -> AuthorizationCodeRequest)
  -> IO (Either OAuthError Issued)
exchangeWith client alter =
  flow $ \granted vault ->
    exchange vault defaultLifetimes client Nothing $
      alter (exchangeRequest (grantedCode granted))

tests :: TestTree
tests =
  testGroup
    "exchange"
    [ issuesAToken
    , keepsTheGrantedScope
    , refusesASecondUse
    , revokesWhatAReplayIssued
    , refusesAnotherClient
    , refusesTheWrongVerifier
    , refusesAMissingRedirect
    , refusesAnotherRedirect
    , refusesAnExpiredCode
    , refusesAnUnknownCode
    ]

issuesAToken :: TestTree
issuesAToken = testCase "a bound code becomes a token" $ do
  r <- exchangeWith confidential id
  fmap (not . T.null . reveal . issuedAccessToken) r @?= Right True

keepsTheGrantedScope :: TestTree
keepsTheGrantedScope = testCase "the token carries the granted scope" $ do
  r <- exchangeWith confidential id
  fmap (Scope.renderScopes . issuedScope) r @?= Right "read"

refusesASecondUse :: TestTree
refusesASecondUse = testCase "a code is not exchanged twice" $ do
  r <- flow $ \granted vault -> do
    let request = exchangeRequest (grantedCode granted)
    _ <- exchange vault defaultLifetimes confidential Nothing request
    exchange vault defaultLifetimes confidential Nothing request
  fmap errorCode (asError r) @?= Just InvalidGrant

revokesWhatAReplayIssued :: TestTree
revokesWhatAReplayIssued = testCase "a replay revokes what the code issued" $ do
  alive <- flow $ \granted vault -> do
    let request = exchangeRequest (grantedCode granted)
    first <- exchange vault defaultLifetimes confidential Nothing request
    _ <- exchange vault defaultLifetimes confidential Nothing request
    case first of
      Left _ -> pure Nothing
      Right issued ->
        findToken
          (vaultTokens vault)
          (fingerprintOf (reveal (issuedAccessToken issued)))
          (Instant 1000)
  void alive @?= Nothing

refusesAnotherClient :: TestTree
refusesAnotherClient = testCase "another client may not exchange the code" $ do
  r <- exchangeWith publicClient id
  fmap errorCode (asError r) @?= Just InvalidGrant

refusesTheWrongVerifier :: TestTree
refusesTheWrongVerifier = testCase "the proof key must match" $ do
  r <- exchangeWith confidential wrongVerifier
  fmap errorCode (asError r) @?= Just InvalidGrant
 where
  wrongVerifier q =
    q
      { exchangedVerifier = CodeVerifier "0000000000000000000000000000000000000000000"
      }

refusesAMissingRedirect :: TestTree
refusesAMissingRedirect = testCase "the endpoint must be presented again" $ do
  r <- exchangeWith confidential (\q -> q{exchangedRedirect = Nothing})
  fmap errorCode (asError r) @?= Just InvalidGrant

refusesAnotherRedirect :: TestTree
refusesAnotherRedirect = testCase "another endpoint is refused" $ do
  r <- exchangeWith confidential elsewhere
  fmap errorCode (asError r) @?= Just InvalidGrant
 where
  elsewhere q =
    q{exchangedRedirect = Just (RedirectUri "https://client.example/other")}

refusesAnExpiredCode :: TestTree
refusesAnExpiredCode = testCase "a code past its deadline is refused" $ do
  r <- flow $ \granted vault -> do
    setNow (Instant 5000)
    exchange vault defaultLifetimes confidential Nothing $
      exchangeRequest (grantedCode granted)
  fmap errorCode (asError r) @?= Just InvalidGrant

refusesAnUnknownCode :: TestTree
refusesAnUnknownCode = testCase "a code never issued is refused" $ do
  r <- flow $ \_ vault ->
    exchange vault defaultLifetimes confidential Nothing $
      exchangeRequest (AuthorizationCode "never-issued")
  fmap errorCode (asError r) @?= Just InvalidGrant

asError :: Either OAuthError a -> Maybe OAuthError
asError = either Just (const Nothing)
