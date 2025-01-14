module Hx.OAuth2.Server.RenewTest (tests) where

import Control.Monad (void)
import Control.Monad.IO.Class (liftIO)
import Data.Maybe (fromMaybe)
import Data.Text qualified as T
import Hx.OAuth2.Core.Client (Client (..))
import Hx.OAuth2.Core.Error (ErrorCode (..), OAuthError (..))
import Hx.OAuth2.Core.Request (
  AuthorizationCodeRequest (..),
  RefreshRequest (..),
 )
import Hx.OAuth2.Core.Scope qualified as Scope
import Hx.OAuth2.Core.Time (Instant (..), defaultLifetimes)
import Hx.OAuth2.Core.Types (RefreshToken (..), Sensitive (..))
import Hx.OAuth2.Server.Authorize (Granted (..), authorize)
import Hx.OAuth2.Server.Fake (Fake, runFake, setNow)
import Hx.OAuth2.Server.Fixture (
  agreeable,
  authorizationRequest,
  codeOnly,
  confidential,
  exchangeRequest,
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

granted :: Client -> (Issued -> Vault Fake -> Fake a) -> IO a
granted client rest = do
  clients <- newClientStore [confidential, codeOnly]
  codes <- newCodeStore
  tokens <- newTokenStore
  refresh <- newRefreshStore
  let vault = vaultOf codes tokens refresh
  runFake (Instant 1000) $ do
    outcome <-
      authorize clients codes agreeable defaultLifetimes (pure True) $
        authorizationRequest (clientIdentifier client) "read"
    case outcome of
      Left _ -> liftIO (assertFailure "the grant was refused")
      Right g -> do
        issued <-
          exchange vault defaultLifetimes client Nothing $
            (exchangeRequest (grantedCode g)){exchangedClient = Nothing}
        case issued of
          Left _ -> liftIO (assertFailure "the exchange was refused")
          Right i -> rest i vault

renewal :: Issued -> RefreshRequest
renewal issued =
  RefreshRequest
    { renewedToken = fromMaybe (RefreshToken "") (issuedRefreshToken issued)
    , renewedScope = Nothing
    , renewedClient = Nothing
    , renewedResources = []
    }

tests :: TestTree
tests =
  testGroup
    "renewal"
    [ issuesARenewal
    , withholdsWhenNotRegistered
    , rotatesTheToken
    , refusesTheSpentToken
    , revokesTheLineageOnReuse
    , narrowsTheScope
    , refusesAWiderScope
    , refusesAnotherClient
    , refusesWhatExpired
    ]

issuesARenewal :: TestTree
issuesARenewal = testCase "a registered client may renew" $ do
  r <- granted confidential (\issued _ -> pure (issuedRefreshToken issued))
  fmap (T.null . reveal) r @?= Just False

withholdsWhenNotRegistered :: TestTree
withholdsWhenNotRegistered = testCase "a client not registered gets none" $ do
  r <- granted codeOnly (\issued _ -> pure (issuedRefreshToken issued))
  void r @?= Nothing

rotatesTheToken :: TestTree
rotatesTheToken = testCase "renewal answers with a different token" $ do
  pair <- granted confidential $ \issued vault -> do
    next <- renew vault defaultLifetimes confidential (renewal issued)
    pure
      ( fmap reveal (issuedRefreshToken issued)
      , either (const Nothing) (fmap reveal . issuedRefreshToken) next
      )
  case pair of
    (Just before, Just after) -> (before /= after) @?= True
    _ -> assertFailure "a renewal token was missing"

refusesTheSpentToken :: TestTree
refusesTheSpentToken = testCase "the spent token is refused" $ do
  r <- granted confidential $ \issued vault -> do
    _ <- renew vault defaultLifetimes confidential (renewal issued)
    renew vault defaultLifetimes confidential (renewal issued)
  fmap errorCode (asError r) @?= Just InvalidGrant

revokesTheLineageOnReuse :: TestTree
revokesTheLineageOnReuse = testCase "a reuse revokes the lineage" $ do
  alive <- granted confidential $ \issued vault -> do
    next <- renew vault defaultLifetimes confidential (renewal issued)
    _ <- renew vault defaultLifetimes confidential (renewal issued)
    case next of
      Left _ -> pure Nothing
      Right later ->
        findToken
          (vaultTokens vault)
          (fingerprintOf (reveal (issuedAccessToken later)))
          (Instant 1000)
  void alive @?= Nothing

narrowsTheScope :: TestTree
narrowsTheScope = testCase "a narrower scope is granted" $ do
  r <- granted confidential $ \issued vault ->
    renew
      vault
      defaultLifetimes
      confidential
      (renewal issued){renewedScope = Just Scope.empty}
  fmap (Scope.renderScopes . issuedScope) r @?= Right ""

refusesAWiderScope :: TestTree
refusesAWiderScope = testCase "a wider scope is refused" $ do
  r <- granted confidential $ \issued vault ->
    renew
      vault
      defaultLifetimes
      confidential
      (renewal issued){renewedScope = Just (Scope.fromList ["read", "write"])}
  fmap errorCode (asError r) @?= Just InvalidScope

refusesAnotherClient :: TestTree
refusesAnotherClient = testCase "another client may not renew" $ do
  r <- granted confidential $ \issued vault ->
    renew vault defaultLifetimes codeOnly (renewal issued)
  fmap errorCode (asError r) @?= Just InvalidGrant

refusesWhatExpired :: TestTree
refusesWhatExpired = testCase "a token past its deadline is refused" $ do
  r <- granted confidential $ \issued vault -> do
    setNow (Instant 9999999)
    renew vault defaultLifetimes confidential (renewal issued)
  fmap errorCode (asError r) @?= Just InvalidGrant

asError :: Either OAuthError a -> Maybe OAuthError
asError = either Just (const Nothing)
