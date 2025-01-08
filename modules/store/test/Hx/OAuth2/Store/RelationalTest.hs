module Hx.OAuth2.Store.RelationalTest (tests) where

import Control.Exception (bracket)
import Control.Monad (void)
import Data.Aeson (object, (.=))
import Data.ByteString.Char8 qualified as BC
import Hx.OAuth2.Core.Client (
  AuthMethod (..),
  Client (..),
  GrantType (..),
 )
import Hx.OAuth2.Core.Detail (noDetails)
import Hx.OAuth2.Core.Redirect (parseRedirect)
import Hx.OAuth2.Core.Scope qualified as Scope
import Hx.OAuth2.Core.Time (Instant (..))
import Hx.OAuth2.Core.Types (
  ClientId (..),
  ClientSecret (..),
  Fingerprint (..),
  Sensitive (..),
 )
import Hx.OAuth2.Store.Ports
import Hx.OAuth2.Store.Relational
import System.Directory (removeFile)
import System.IO.Temp (emptySystemTempFile)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase, (@?=))

fingerprint :: String -> Fingerprint
fingerprint = Fingerprint . BC.pack

registered :: Client
registered =
  Client
    { clientIdentifier = ClientId "web"
    , clientSecretHash = Nothing
    , clientRedirects =
        either (const []) pure (parseRedirect "https://client.example/cb")
    , clientGrants = [AuthorizationCodeGrantType, RefreshTokenGrantType]
    , clientScopes = Scope.fromList ["read", "write"]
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

withSchema :: (Schema -> IO a) -> IO a
withSchema use = do
  place <- emptySystemTempFile "hx-oauth2.db"
  bracket (openSchema place) (\s -> closeSchema s >> removeFile place) $ \schema -> do
    _ <- migrate schema
    use schema

tests :: TestTree
tests =
  testGroup
    "relational"
    [ testGroup "schema" [appliesMigrations, appliesThemOnce]
    , testGroup
        "clients"
        [ keepsAClient
        , forgetsAClient
        , keepsTheRegistrationDigest
        , keepsTheKeyMaterial
        ]
    , testGroup
        "codes"
        [ consumesACodeOnce
        , namesWhatAReplayIssued
        , refusesAnExpiredCode
        ]
    , testGroup "tokens" [findsASavedToken, missesAnExpiredToken, sweepsWhatRanOut]
    , testGroup
        "refresh"
        [ rotatesARefreshToken
        , namesTheLineageOnReuse
        , revokesALineage
        ]
    ]

appliesMigrations :: TestTree
appliesMigrations = testCase "the schema reaches its version" $
  withSchema $ \schema -> do
    version <- schemaVersion schema
    version @?= 3

appliesThemOnce :: TestTree
appliesThemOnce = testCase "applying again changes nothing" $
  withSchema $ \schema -> do
    again <- migrate schema
    again @?= 3

keepsAClient :: TestTree
keepsAClient = testCase "a client is read back as it was written" $
  withSchema $ \schema -> do
    let store = relationalClientStore schema
    saveClient store registered (fingerprint "r")
    found <- findClient store (ClientId "web")
    fmap
      (\c -> (clientIdentifier c, clientGrants c, Scope.renderScopes (clientScopes c)))
      found
      @?= Just
        ( ClientId "web"
        , [AuthorizationCodeGrantType, RefreshTokenGrantType]
        , "read write"
        )

forgetsAClient :: TestTree
forgetsAClient = testCase "a forgotten client is gone" $
  withSchema $ \schema -> do
    let store = relationalClientStore schema
    saveClient store registered (fingerprint "r")
    forgetClient store (ClientId "web")
    found <- findClient store (ClientId "web")
    void found @?= Nothing

keepsTheKeyMaterial :: TestTree
keepsTheKeyMaterial = testCase "the key set and shared secret are read back" $
  withSchema $ \schema -> do
    let store = relationalClientStore schema
        key =
          object
            [ "kty" .= ("RSA" :: String)
            , "n" .= ("abc" :: String)
            , "e" .= ("AQAB" :: String)
            ]
        client =
          registered
            { clientAuthMethod = ClientSecretJwt
            , clientKeys = [key]
            , clientSharedSecret = Just (ClientSecret "shared")
            }
    saveClient store client (fingerprint "r")
    found <- findClient store (ClientId "web")
    fmap
      (\c -> (clientKeys c, fmap reveal (clientSharedSecret c)))
      found
      @?= Just ([key], Just "shared")

keepsTheRegistrationDigest :: TestTree
keepsTheRegistrationDigest = testCase "the registration digest is kept" $
  withSchema $ \schema -> do
    let store = relationalClientStore schema
    saveClient store registered (fingerprint "r")
    held <- registrationDigest store (ClientId "web")
    held @?= Just (fingerprint "r")

consumesACodeOnce :: TestTree
consumesACodeOnce = testCase "a code is answered once" $
  withSchema $ \schema -> do
    let store = relationalCodeStore schema
    saveCode store (fingerprint "a") (storedCode (Instant 100))
    first' <- consumeCode store (fingerprint "a") (Instant 50)
    again <- consumeCode store (fingerprint "a") (Instant 50)
    (first', again) @?= (CodeFresh (storedCode (Instant 100)), CodeReplayed [])

namesWhatAReplayIssued :: TestTree
namesWhatAReplayIssued = testCase "a replay names what the code issued" $
  withSchema $ \schema -> do
    let store = relationalCodeStore schema
    saveCode store (fingerprint "a") (storedCode (Instant 100))
    _ <- consumeCode store (fingerprint "a") (Instant 50)
    recordIssued store (fingerprint "a") (fingerprint "token")
    again <- consumeCode store (fingerprint "a") (Instant 50)
    again @?= CodeReplayed [fingerprint "token"]

refusesAnExpiredCode :: TestTree
refusesAnExpiredCode = testCase "a code past its deadline is refused" $
  withSchema $ \schema -> do
    let store = relationalCodeStore schema
    saveCode store (fingerprint "a") (storedCode (Instant 100))
    taken <- consumeCode store (fingerprint "a") (Instant 101)
    taken @?= CodeExpired

findsASavedToken :: TestTree
findsASavedToken = testCase "a saved token is found" $
  withSchema $ \schema -> do
    let store = relationalTokenStore schema
    saveToken store (fingerprint "t") (storedToken (Instant 100))
    found <- findToken store (fingerprint "t") (Instant 50)
    found @?= Just (storedToken (Instant 100))

missesAnExpiredToken :: TestTree
missesAnExpiredToken = testCase "a token past its deadline is not found" $
  withSchema $ \schema -> do
    let store = relationalTokenStore schema
    saveToken store (fingerprint "t") (storedToken (Instant 100))
    found <- findToken store (fingerprint "t") (Instant 101)
    found @?= Nothing

sweepsWhatRanOut :: TestTree
sweepsWhatRanOut = testCase "sweeping removes what ran out" $
  withSchema $ \schema -> do
    let store = relationalTokenStore schema
    saveToken store (fingerprint "t") (storedToken (Instant 100))
    sweep schema (Instant 200)
    found <- findToken store (fingerprint "t") (Instant 50)
    found @?= Nothing

rotatesARefreshToken :: TestTree
rotatesARefreshToken = testCase "a refresh token is answered once" $
  withSchema $ \schema -> do
    let store = relationalRefreshStore schema
    saveRefresh store (fingerprint "r") (storedRefresh (Instant 100))
    taken <- consumeRefresh store (fingerprint "r") (Instant 50)
    taken @?= RefreshFresh (storedRefresh (Instant 100))

namesTheLineageOnReuse :: TestTree
namesTheLineageOnReuse = testCase "a reuse names the lineage" $
  withSchema $ \schema -> do
    let store = relationalRefreshStore schema
    saveRefresh store (fingerprint "r") (storedRefresh (Instant 100))
    _ <- consumeRefresh store (fingerprint "r") (Instant 50)
    again <- consumeRefresh store (fingerprint "r") (Instant 50)
    again @?= RefreshReplayed "line"

revokesALineage :: TestTree
revokesALineage = testCase "revoking a lineage names its tokens" $
  withSchema $ \schema -> do
    let store = relationalRefreshStore schema
    saveRefresh store (fingerprint "r") (storedRefresh (Instant 100))
    attachAccess store "line" (fingerprint "a")
    revoked <- revokeFamily store "line"
    found <- findRefresh store (fingerprint "r") (Instant 50)
    (revoked, void found) @?= ([fingerprint "a"], Nothing)
