module Hx.OAuth2.Client.InteropTest (tests) where

import Control.Concurrent (forkIO, killThread)
import Control.Exception (bracket)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Hx.OAuth2.Client.Endpoints (Endpoints (..))
import Hx.OAuth2.Client.Http
import Hx.OAuth2.Client.Request (
  AuthStyle (..),
  Registration (..),
  authorizationUrl,
 )
import Hx.OAuth2.Core.Client (
  AuthMethod (..),
  Client (..),
  GrantType (..),
 )
import Hx.OAuth2.Core.Redirect (parseRedirect)
import Hx.OAuth2.Core.Scope qualified as Scope
import Hx.OAuth2.Core.Time (Seconds (..), defaultLifetimes)
import Hx.OAuth2.Core.Types (
  AuthorizationCode (..),
  ClientId (..),
  ClientSecret (..),
  CodeVerifier (..),
  Issuer (..),
  RefreshToken (..),
  StateValue (..),
  UserCode (..),
 )
import Hx.OAuth2.Http.Wire (
  DeviceResponse (..),
  IntrospectionResponse (..),
  TokenResponse (..),
 )
import Hx.OAuth2.Jose.Digest (hashSecret)
import Hx.OAuth2.Jose.Keys (SigningKey, keySetOf)
import Hx.OAuth2.Jose.Sign (generateSigningKey)
import Hx.OAuth2.Server.Audit (silent)
import Hx.OAuth2.Server.Consent (permissive)
import Hx.OAuth2.Server.Dpop (newReplayCache)
import Hx.OAuth2.Server.Health (healthy)
import Hx.OAuth2.Server.Http (Environment (..))
import Hx.OAuth2.Server.Limit (unlimited)
import Hx.OAuth2.Server.Mint (signed)
import Hx.OAuth2.Server.Observe (uncounted)
import Hx.OAuth2.Server.Runtime (App, application, runApp)
import Hx.OAuth2.Server.Token (Vault (..))
import Hx.OAuth2.Store.Memory (
  newClientStore,
  newCodeStore,
  newDeviceStore,
  newRefreshStore,
  newRequestStore,
  newTokenStore,
 )
import Hx.OAuth2.Store.Ports (DeviceState (..), DeviceStore (..))
import Jose.Jwa (JwsAlg (..))
import Network.HTTP.Client (
  Manager,
  Request (..),
  Response (..),
  defaultManagerSettings,
  httpLbs,
  newManager,
  parseRequest,
 )
import Network.HTTP.Types (statusCode)
import Network.Wai.Handler.Warp (
  Port,
  defaultSettings,
  openFreePort,
  runSettingsSocket,
 )
import Servant (runHandler)
import Test.Tasty (TestTree, testGroup, withResource)
import Test.Tasty.HUnit (assertFailure, testCase, (@?=))

verifier :: CodeVerifier
verifier = CodeVerifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

confidential :: Client
confidential =
  Client
    { clientIdentifier = ClientId "web"
    , clientSecretHash = Just (hashSecret (ClientSecret "s3cret"))
    , clientRedirects =
        either (const []) pure (parseRedirect "https://client.example/cb")
    , clientGrants =
        [ AuthorizationCodeGrantType
        , RefreshTokenGrantType
        , ClientCredentialsGrantType
        ]
    , clientScopes = Scope.fromList ["read", "write"]
    , clientAuthMethod = ClientSecretBasic
    , clientLifetimes = Nothing
    , clientKeys = []
    , clientSharedSecret = Nothing
    }

appliance :: Client
appliance =
  confidential
    { clientIdentifier = ClientId "device"
    , clientSecretHash = Nothing
    , clientRedirects = []
    , clientGrants = [DeviceCodeGrantType]
    , clientScopes = Scope.fromList ["read"]
    , clientAuthMethod = NoAuthentication
    }

registration :: Registration
registration =
  Registration
    { registeredClient = ClientId "web"
    , registeredSecret = Just (ClientSecret "s3cret")
    , registeredRedirect = Just "https://client.example/cb"
    , registeredScopes = Scope.fromList ["read"]
    , registeredStyle = InHeader
    , registeredResources = []
    }

deviceRegistration :: Registration
deviceRegistration =
  registration
    { registeredClient = ClientId "device"
    , registeredSecret = Nothing
    , registeredRedirect = Nothing
    , registeredStyle = NoCredentials
    }

served :: SigningKey -> Port -> IO (Environment App)
served key port = do
  clients <- newClientStore [confidential, appliance]
  codes <- newCodeStore
  tokens <- newTokenStore
  refresh <- newRefreshStore
  devices <- newDeviceStore
  proofs <- newReplayCache (Seconds 300)
  pushed <- newRequestStore
  pure
    Environment
      { environmentClients = clients
      , environmentVault = Vault codes tokens refresh (signed key) (issuerAt port)
      , environmentLifetimes = defaultLifetimes
      , environmentConsent = permissive (pure (Just "alice"))
      , environmentDevices = devices
      , environmentLimiter = unlimited
      , environmentProofs = proofs
      , environmentPushed = pushed
      , environmentAudit = silent
      , environmentProbe = healthy
      , environmentMeter = uncounted
      , environmentKeys = keySetOf [key]
      , environmentIssuer = issuerAt port
      , environmentScopes = Scope.fromList ["read", "write"]
      , environmentVerification = "https://elsewhere.example/enter"
      }

issuerAt :: Port -> Issuer
issuerAt port = Issuer (T.pack ("http://127.0.0.1:" <> show port))

withInterop
  :: IO SigningKey
  -> (Environment App -> Session -> Port -> IO a)
  -> IO a
withInterop held use = do
  key <- held
  manager <- newManager defaultManagerSettings
  (port, socket) <- openFreePort
  running <- served key port
  bracket
    (forkIO (runSettingsSocket defaultSettings socket (application running)))
    killThread
    ( \_ -> do
        found <- discover manager (T.pack ("http://127.0.0.1:" <> show port))
        case found of
          Left failure -> assertFailure (show failure)
          Right endpoints ->
            use running (newSession manager registration endpoints) port
    )

tests :: TestTree
tests =
  withResource (generateSigningKey 256 "interop" RS256) (const (pure ())) $ \key ->
    testGroup
      "self interoperability"
      [ describesItself key
      , runsTheCodeFlow key
      , renewsAndRotates key
      , grantsOnItsOwnBehalf key
      , looksIntoAndWithdraws key
      , runsTheDeviceFlow key
      ]

describesItself :: IO SigningKey -> TestTree
describesItself key = testCase "the client reads the server description" $
  withInterop key $ \_ session port ->
    endpointToken (sessionEndpoints session)
      @?= T.pack ("http://127.0.0.1:" <> show port <> "/token")

codeFrom :: Manager -> Session -> IO AuthorizationCode
codeFrom manager session =
  case authorizationUrl
    registration
    (sessionEndpoints session)
    verifier
    (StateValue "xyz") of
    Left reason -> assertFailure (T.unpack reason)
    Right target -> do
      request <- parseRequest (T.unpack target)
      response <- httpLbs request{redirectCount = 0} manager
      case lookup "Location" (responseHeaders response) of
        Nothing -> assertFailure "the answer carried no redirection"
        Just location -> do
          statusCode (responseStatus response) @?= 302
          case parameter "code" (TE.decodeUtf8 location) of
            Nothing -> assertFailure "the redirection carried no code"
            Just code -> pure (AuthorizationCode code)

parameter :: Text -> Text -> Maybe Text
parameter name raw =
  lookup name [pairOf part | part <- T.splitOn "&" query]
 where
  query = T.drop 1 (T.dropWhile (/= '?') raw)
  pairOf part = case T.breakOn "=" part of
    (k, v) -> (k, T.drop 1 v)

runsTheCodeFlow :: IO SigningKey -> TestTree
runsTheCodeFlow key = testCase "the client runs the code flow" $
  withInterop key $ \_ session _ -> do
    code <- codeFrom (sessionManager session) session
    issued <- exchangeCode session code verifier
    fmap responseTokenType issued @?= Right "Bearer"

renewsAndRotates :: IO SigningKey -> TestTree
renewsAndRotates key = testCase "the client renews what it was given" $
  withInterop key $ \_ session _ -> do
    code <- codeFrom (sessionManager session) session
    issued <- exchangeCode session code verifier
    case issued of
      Left failure -> assertFailure (show failure)
      Right token -> case responseRefreshToken token of
        Nothing -> assertFailure "no renewal was offered"
        Just renewal -> do
          again <- renewToken session (RefreshToken renewal)
          fmap ((/= responseAccessToken token) . responseAccessToken) again
            @?= Right True

grantsOnItsOwnBehalf :: IO SigningKey -> TestTree
grantsOnItsOwnBehalf key = testCase "the client asks on its own behalf" $
  withInterop key $ \_ session _ -> do
    issued <- grantDirectly session
    fmap responseScope issued @?= Right (Just "read")

looksIntoAndWithdraws :: IO SigningKey -> TestTree
looksIntoAndWithdraws key = testCase "the client looks into and withdraws" $
  withInterop key $ \_ session _ -> do
    issued <- grantDirectly session
    case issued of
      Left failure -> assertFailure (show failure)
      Right token -> do
        before <- introspectToken session (responseAccessToken token)
        _ <- revokeToken session (responseAccessToken token)
        after <- introspectToken session (responseAccessToken token)
        (fmap introspectedActive before, fmap introspectedActive after)
          @?= (Right True, Right False)

runsTheDeviceFlow :: IO SigningKey -> TestTree
runsTheDeviceFlow key = testCase "the client runs the device flow" $
  withInterop key $ \environment session _ -> do
    let appliance' = session{sessionRegistration = deviceRegistration}
    begun <- beginDevice appliance'
    case begun of
      Left failure -> assertFailure (show failure)
      Right device -> do
        _ <-
          runHandler'
            ( decideDevice
                (environmentDevices environment)
                (UserCode (deviceResponseUserCode device))
                (DeviceApproved "alice")
            )
        issued <- awaitDevice appliance' device 2
        fmap responseTokenType issued @?= Right "Bearer"
 where
  runHandler' action = do
    outcome <- runHandler (runApp action)
    either (assertFailure . show) pure outcome
