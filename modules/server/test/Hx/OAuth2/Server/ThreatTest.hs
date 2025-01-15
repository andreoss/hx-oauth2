module Hx.OAuth2.Server.ThreatTest (tests) where

import Control.Monad (void)
import Control.Monad.IO.Class (liftIO)
import Data.Text qualified as T
import Hx.OAuth2.Core.Error (ErrorCode (..), OAuthError (..))
import Hx.OAuth2.Core.Redirect (parseRedirect)
import Hx.OAuth2.Core.Request (
  AuthorizationCodeRequest (..),
  AuthorizationRequest (..),
  RefreshRequest (..),
  decodeAuthorizationRequest,
  fromPairs,
 )
import Hx.OAuth2.Core.Scope qualified as Scope
import Hx.OAuth2.Core.Time (Instant (..), defaultLifetimes)
import Hx.OAuth2.Core.Types (
  ClientId (..),
  ClientSecret (..),
  CodeVerifier (..),
  RedirectUri (..),
  Sensitive (..),
 )
import Hx.OAuth2.Core.Validation (toEither)
import Hx.OAuth2.Server.Authorize (Granted (..), authorize)
import Hx.OAuth2.Server.ClientAuth (Presented (..), authenticate)
import Hx.OAuth2.Server.Dpop (newReplayCache)
import Hx.OAuth2.Server.Fake (Fake, runFake)
import Hx.OAuth2.Server.Fixture (
  agreeable,
  authorizationRequest,
  confidential,
  exchangeRequest,
  publicClient,
  testIssuer,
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

flow :: (Granted -> Vault Fake -> Fake a) -> IO a
flow rest = do
  clients <- newClientStore [confidential, publicClient]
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
      Right granted -> rest granted vault

tests :: TestTree
tests =
  testGroup
    "threats"
    [ openRedirectorIsRefused
    , codeInterceptionNeedsTheVerifier
    , codeReplayRevokesWhatItIssued
    , codeReplayRevokesTheRenewal
    , codeReplayRevokesWhatTheRenewalBecame
    , codeIsBoundToItsClient
    , codeIsBoundToItsEndpoint
    , credentialsAreNeverEchoed
    , unknownClientLooksLikeAWrongSecret
    , downgradeToPlainIsRefused
    , tokensAreHeldOnlyAsDigests
    , scopeCannotGrowOnRenewal
    ]

openRedirectorIsRefused :: TestTree
openRedirectorIsRefused = testCase "an unregistered endpoint is never answered on" $ do
  clients <- newClientStore [confidential]
  codes <- newCodeStore
  outcome <-
    runFake (Instant 1000) $
      authorize clients codes agreeable defaultLifetimes (pure True) $
        (authorizationRequest (ClientId "web") "read")
          { requestedRedirect =
              either (const Nothing) Just (parseRedirect "https://attacker.example/cb")
          }
  either (const True) (const False) outcome @?= True

codeInterceptionNeedsTheVerifier :: TestTree
codeInterceptionNeedsTheVerifier =
  testCase "a stolen code is useless without the verifier" $ do
    outcome <- flow $ \granted vault ->
      exchange vault defaultLifetimes confidential Nothing $
        (exchangeRequest (grantedCode granted))
          { exchangedVerifier = CodeVerifier (T.replicate 43 "a")
          }
    fmap errorCode (asError outcome) @?= Just InvalidGrant

codeReplayRevokesWhatItIssued :: TestTree
codeReplayRevokesWhatItIssued =
  testCase "a replayed code takes the token it issued with it" $ do
    alive <- flow $ \granted vault -> do
      let request = exchangeRequest (grantedCode granted)
      first' <- exchange vault defaultLifetimes confidential Nothing request
      _ <- exchange vault defaultLifetimes confidential Nothing request
      case first' of
        Left _ -> pure Nothing
        Right issued ->
          findToken
            (vaultTokens vault)
            (fingerprintOf (reveal (issuedAccessToken issued)))
            (Instant 1000)
    void alive @?= Nothing

codeReplayRevokesTheRenewal :: TestTree
codeReplayRevokesTheRenewal =
  testCase "a replayed code takes the renewal it issued with it" $ do
    outcome <- flow $ \granted vault -> do
      let request = exchangeRequest (grantedCode granted)
      first' <- exchange vault defaultLifetimes confidential Nothing request
      _ <- exchange vault defaultLifetimes confidential Nothing request
      case renewalOf first' of
        Nothing -> pure Nothing
        Just renewal ->
          Just
            <$> renew
              vault
              defaultLifetimes
              confidential
              RefreshRequest
                { renewedToken = renewal
                , renewedScope = Nothing
                , renewedClient = Nothing
                , renewedResources = []
                }
    fmap (fmap errorCode . asError) outcome @?= Just (Just InvalidGrant)
 where
  renewalOf = either (const Nothing) issuedRefreshToken

codeReplayRevokesWhatTheRenewalBecame :: TestTree
codeReplayRevokesWhatTheRenewalBecame =
  testCase "a replayed code takes a renewal that has since rotated" $ do
    outcome <- flow $ \granted vault -> do
      let request = exchangeRequest (grantedCode granted)
      first' <- exchange vault defaultLifetimes confidential Nothing request
      rotated <- traverse (renewal vault) (renewalOf first')
      _ <- exchange vault defaultLifetimes confidential Nothing request
      traverse (renewal vault) (rotated >>= renewalOf)
    fmap (fmap errorCode . asError) outcome @?= Just (Just InvalidGrant)
 where
  renewalOf = either (const Nothing) issuedRefreshToken
  renewal vault held =
    renew
      vault
      defaultLifetimes
      confidential
      RefreshRequest
        { renewedToken = held
        , renewedScope = Nothing
        , renewedClient = Nothing
        , renewedResources = []
        }

codeIsBoundToItsClient :: TestTree
codeIsBoundToItsClient = testCase "another client cannot spend the code" $ do
  outcome <- flow $ \granted vault ->
    exchange vault defaultLifetimes publicClient Nothing $
      exchangeRequest (grantedCode granted)
  fmap errorCode (asError outcome) @?= Just InvalidGrant

codeIsBoundToItsEndpoint :: TestTree
codeIsBoundToItsEndpoint = testCase "another endpoint cannot spend the code" $ do
  outcome <- flow $ \granted vault ->
    exchange vault defaultLifetimes confidential Nothing $
      (exchangeRequest (grantedCode granted))
        { exchangedRedirect = Just (RedirectUri "https://client.example/other")
        }
  fmap errorCode (asError outcome) @?= Just InvalidGrant

credentialsAreNeverEchoed :: TestTree
credentialsAreNeverEchoed = testCase "nothing secret is ever rendered" $ do
  outcome <- flow $ \granted _ -> pure (show (grantedCode granted))
  T.isInfixOf "redacted" (T.pack outcome) @?= True

unknownClientLooksLikeAWrongSecret :: TestTree
unknownClientLooksLikeAWrongSecret =
  testCase "an unknown client is refused as any other is" $ do
    store <- newClientStore [confidential]
    cache <- newReplayCache 300
    (unknown, wrong) <- runFake (Instant 1000) $ do
      a <-
        authenticate store cache testIssuer $
          PresentedBasic (ClientId "ghost") (ClientSecret "s3cret")
      b <-
        authenticate store cache testIssuer $
          PresentedBasic (ClientId "web") (ClientSecret "wrong")
      pure (asError a, asError b)
    unknown @?= wrong

downgradeToPlainIsRefused :: TestTree
downgradeToPlainIsRefused =
  testCase "the weaker challenge method is refused" $
    either (const True) (const False) (toEither (decodeAuthorizationRequest given))
      @?= True
 where
  given =
    fromPairs
      [ ("response_type", "code")
      , ("client_id", "web")
      , ("code_challenge", T.replicate 43 "a")
      , ("code_challenge_method", "plain")
      ]

tokensAreHeldOnlyAsDigests :: TestTree
tokensAreHeldOnlyAsDigests = testCase "a token is never held in the clear" $ do
  outcome <- flow $ \granted vault -> do
    issued <-
      exchange
        vault
        defaultLifetimes
        confidential
        Nothing
        (exchangeRequest (grantedCode granted))
    case issued of
      Left _ -> pure Nothing
      Right token -> do
        byValue <-
          findToken
            (vaultTokens vault)
            (fingerprintOf "not the digest")
            (Instant 1000)
        byDigest <-
          findToken
            (vaultTokens vault)
            (fingerprintOf (reveal (issuedAccessToken token)))
            (Instant 1000)
        pure (Just (void byValue, void byDigest))
  outcome @?= Just (Nothing, Just ())

scopeCannotGrowOnRenewal :: TestTree
scopeCannotGrowOnRenewal = testCase "a renewal cannot ask for more" $ do
  outcome <- flow $ \granted vault -> do
    issued <-
      exchange
        vault
        defaultLifetimes
        confidential
        Nothing
        (exchangeRequest (grantedCode granted))
    case issued of
      Left _ -> pure Nothing
      Right token -> case issuedRefreshToken token of
        Nothing -> pure Nothing
        Just renewal ->
          Just
            <$> renew
              vault
              defaultLifetimes
              confidential
              RefreshRequest
                { renewedToken = renewal
                , renewedScope = Just (Scope.fromList ["read", "write"])
                , renewedClient = Nothing
                , renewedResources = []
                }
  fmap (fmap errorCode . asError) outcome @?= Just (Just InvalidScope)

asError :: Either OAuthError a -> Maybe OAuthError
asError = either Just (const Nothing)
