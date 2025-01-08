module Hx.OAuth2.Store.MemoryTest (tests) where

import Data.ByteString.Char8 qualified as BC
import Hx.OAuth2.Core.Client (
  AuthMethod (..),
  Client (..),
  GrantType (..),
 )
import Hx.OAuth2.Core.Detail (noDetails)
import Hx.OAuth2.Core.Scope qualified as Scope
import Hx.OAuth2.Core.Time (Instant (..))
import Hx.OAuth2.Core.Types (ClientId (..), Fingerprint (..))
import Hx.OAuth2.Store.Memory
import Hx.OAuth2.Store.Ports
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase, (@?=))

fingerprint :: String -> Fingerprint
fingerprint = Fingerprint . BC.pack

client :: Client
client =
  Client
    { clientIdentifier = ClientId "web"
    , clientSecretHash = Nothing
    , clientRedirects = []
    , clientGrants = [AuthorizationCodeGrantType]
    , clientScopes = Scope.fromList ["read"]
    , clientAuthMethod = NoAuthentication
    , clientLifetimes = Nothing
    , clientKeys = []
    , clientSharedSecret = Nothing
    }

storedCode :: Instant -> StoredCode
storedCode expiry =
  StoredCode
    { codeClient = ClientId "web"
    , codeSubject = "alice"
    , codeRedirect = Nothing
    , codeScope = Scope.fromList ["read"]
    , codeChallenge = "challenge"
    , codeResources = []
    , codeDetails = noDetails
    , codeContext = Nothing
    , codeAuthenticatedAt = Nothing
    , codeExpiry = expiry
    }

storedToken :: Instant -> StoredToken
storedToken expiry =
  StoredToken
    { tokenClient = ClientId "web"
    , tokenActor = Nothing
    , tokenSubject = Just "alice"
    , tokenScope = Scope.fromList ["read"]
    , tokenResources = []
    , tokenDetails = noDetails
    , tokenContext = Nothing
    , tokenAuthenticatedAt = Nothing
    , tokenConfirmation = Nothing
    , tokenExpiry = expiry
    }

tests :: TestTree
tests =
  testGroup
    "memory"
    [ testGroup "clients" [findsRegistered, missesUnregistered]
    , testGroup
        "codes"
        [ consumesOnce
        , refusesSecondUse
        , remembersIssued
        , refusesExpired
        , removesExpired
        , missesUnknown
        ]
    , testGroup
        "tokens"
        [ findsSaved
        , missesExpiredToken
        , missesDeleted
        , keepsOthersOnDelete
        ]
    , refreshTests
    ]

findsRegistered :: TestTree
findsRegistered = testCase "a registered client is found" $ do
  store <- newClientStore [client]
  found <- findClient store (ClientId "web")
  fmap clientIdentifier found @?= Just (ClientId "web")

missesUnregistered :: TestTree
missesUnregistered = testCase "an unregistered client is not found" $ do
  store <- newClientStore [client]
  found <- findClient store (ClientId "other")
  fmap clientIdentifier found @?= Nothing

consumesOnce :: TestTree
consumesOnce = testCase "a code is answered once" $ do
  store <- newCodeStore
  saveCode store (fingerprint "a") (storedCode (Instant 100))
  taken <- consumeCode store (fingerprint "a") (Instant 50)
  taken @?= CodeFresh (storedCode (Instant 100))

refusesSecondUse :: TestTree
refusesSecondUse = testCase "a code is not answered twice" $ do
  store <- newCodeStore
  saveCode store (fingerprint "a") (storedCode (Instant 100))
  _ <- consumeCode store (fingerprint "a") (Instant 50)
  again <- consumeCode store (fingerprint "a") (Instant 50)
  again @?= CodeReplayed []

refusesExpired :: TestTree
refusesExpired = testCase "a code past its deadline is not answered" $ do
  store <- newCodeStore
  saveCode store (fingerprint "a") (storedCode (Instant 100))
  taken <- consumeCode store (fingerprint "a") (Instant 101)
  taken @?= CodeExpired

removesExpired :: TestTree
removesExpired = testCase "a code past its deadline is gone" $ do
  store <- newCodeStore
  saveCode store (fingerprint "a") (storedCode (Instant 100))
  _ <- consumeCode store (fingerprint "a") (Instant 101)
  again <- consumeCode store (fingerprint "a") (Instant 50)
  again @?= CodeUnknown

missesUnknown :: TestTree
missesUnknown = testCase "an unknown code is not answered" $ do
  store <- newCodeStore
  taken <- consumeCode store (fingerprint "none") (Instant 50)
  taken @?= CodeUnknown

findsSaved :: TestTree
findsSaved = testCase "a saved token is found" $ do
  store <- newTokenStore
  saveToken store (fingerprint "t") (storedToken (Instant 100))
  found <- findToken store (fingerprint "t") (Instant 50)
  found @?= Just (storedToken (Instant 100))

missesExpiredToken :: TestTree
missesExpiredToken = testCase "a token past its deadline is not found" $ do
  store <- newTokenStore
  saveToken store (fingerprint "t") (storedToken (Instant 100))
  found <- findToken store (fingerprint "t") (Instant 101)
  found @?= Nothing

missesDeleted :: TestTree
missesDeleted = testCase "a deleted token is not found" $ do
  store <- newTokenStore
  saveToken store (fingerprint "t") (storedToken (Instant 100))
  deleteToken store (fingerprint "t")
  found <- findToken store (fingerprint "t") (Instant 50)
  found @?= Nothing

keepsOthersOnDelete :: TestTree
keepsOthersOnDelete = testCase "deleting one token keeps the rest" $ do
  store <- newTokenStore
  saveToken store (fingerprint "t") (storedToken (Instant 100))
  saveToken store (fingerprint "u") (storedToken (Instant 200))
  deleteToken store (fingerprint "t")
  found <- findToken store (fingerprint "u") (Instant 50)
  found @?= Just (storedToken (Instant 200))

remembersIssued :: TestTree
remembersIssued = testCase "a replay names what the code issued" $ do
  store <- newCodeStore
  saveCode store (fingerprint "a") (storedCode (Instant 100))
  _ <- consumeCode store (fingerprint "a") (Instant 50)
  recordIssued store (fingerprint "a") (fingerprint "token")
  again <- consumeCode store (fingerprint "a") (Instant 50)
  again @?= CodeReplayed [fingerprint "token"]

storedRefresh :: Instant -> StoredRefresh
storedRefresh expiry =
  StoredRefresh
    { refreshClient = ClientId "web"
    , refreshSubject = "alice"
    , refreshScope = Scope.fromList ["read"]
    , refreshResources = []
    , refreshFamily = "line"
    , refreshExpiry = expiry
    }

refreshTests :: TestTree
refreshTests =
  testGroup
    "refresh"
    [ findsLiveRefresh
    , missesExpiredRefresh
    , consumesRefreshOnce
    , namesTheLineageOnReuse
    , revokesTheLineage
    , forgetsTheLineageAfterRevocation
    ]

findsLiveRefresh :: TestTree
findsLiveRefresh = testCase "a live token is found" $ do
  store <- newRefreshStore
  saveRefresh store (fingerprint "r") (storedRefresh (Instant 100))
  found <- findRefresh store (fingerprint "r") (Instant 50)
  found @?= Just (storedRefresh (Instant 100))

missesExpiredRefresh :: TestTree
missesExpiredRefresh = testCase "a token past its deadline is not found" $ do
  store <- newRefreshStore
  saveRefresh store (fingerprint "r") (storedRefresh (Instant 100))
  found <- findRefresh store (fingerprint "r") (Instant 101)
  found @?= Nothing

consumesRefreshOnce :: TestTree
consumesRefreshOnce = testCase "a token is answered once" $ do
  store <- newRefreshStore
  saveRefresh store (fingerprint "r") (storedRefresh (Instant 100))
  taken <- consumeRefresh store (fingerprint "r") (Instant 50)
  taken @?= RefreshFresh (storedRefresh (Instant 100))

namesTheLineageOnReuse :: TestTree
namesTheLineageOnReuse = testCase "a reuse names the lineage" $ do
  store <- newRefreshStore
  saveRefresh store (fingerprint "r") (storedRefresh (Instant 100))
  _ <- consumeRefresh store (fingerprint "r") (Instant 50)
  again <- consumeRefresh store (fingerprint "r") (Instant 50)
  again @?= RefreshReplayed "line"

revokesTheLineage :: TestTree
revokesTheLineage = testCase "revoking a lineage names its tokens" $ do
  store <- newRefreshStore
  saveRefresh store (fingerprint "r") (storedRefresh (Instant 100))
  attachAccess store "line" (fingerprint "a")
  revoked <- revokeFamily store "line"
  revoked @?= [fingerprint "a"]

forgetsTheLineageAfterRevocation :: TestTree
forgetsTheLineageAfterRevocation = testCase "a revoked lineage is gone" $ do
  store <- newRefreshStore
  saveRefresh store (fingerprint "r") (storedRefresh (Instant 100))
  _ <- revokeFamily store "line"
  found <- findRefresh store (fingerprint "r") (Instant 50)
  taken <- consumeRefresh store (fingerprint "r") (Instant 50)
  (found, taken) @?= (Nothing, RefreshUnknown)
