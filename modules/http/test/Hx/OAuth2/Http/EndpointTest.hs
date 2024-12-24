module Hx.OAuth2.Http.EndpointTest (tests) where

import Data.Aeson (decode)
import qualified Data.CaseInsensitive as CI
import qualified Data.ByteString.Lazy as BL
import Data.Text (Text)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Hx.OAuth2.Core.Client
  ( AuthMethod (..)
  , Client (..)
  , GrantType (..)
  )
import Hx.OAuth2.Core.Redirect (parseRedirect)
import qualified Hx.OAuth2.Core.Scope as Scope
import Hx.OAuth2.Core.Types
  ( ClientId (..)
  , ClientSecret (..)
  , Issuer (..)
  , UserCode (..)
  )
import Hx.OAuth2.Http.Wire
  ( DeviceResponse (..)
  , ErrorResponse (..)
  , IntrospectionResponse (..)
  , Metadata (..)
  , TokenResponse (..)
  )
import Hx.OAuth2.Jose.Base64 (encodeBase64)
import Hx.OAuth2.Jose.Digest (hashSecret)
import Hx.OAuth2.Server.Consent (permissive)
import Hx.OAuth2.Server.Http (Environment (..))
import Hx.OAuth2.Core.Time (Seconds (..), defaultLifetimes)
import Hx.OAuth2.Server.Limit (newFixedWindow, unlimited)
import Hx.OAuth2.Server.Token (Vault (..))
import Hx.OAuth2.Server.Runtime (App, application, runApp)
import Servant (runHandler)
import Hx.OAuth2.Store.Ports (DeviceState (..), DeviceStore (..))
import Hx.OAuth2.Store.Memory
  ( newClientStore
  , newCodeStore
  , newDeviceStore
  , newRefreshStore
  , newTokenStore
  )
import Network.HTTP.Client
  ( Manager
  , Request (..)
  , Response (..)
  , defaultManagerSettings
  , httpLbs
  , newManager
  , parseRequest
  , urlEncodedBody
  )
import Network.HTTP.Types (statusCode)
import Network.Wai.Handler.Warp (Port, testWithApplication)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertFailure, testCase, (@?=))

verifier :: Text
verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

challenge :: Text
challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

registered :: Client
registered =
  Client
    { clientIdentifier = ClientId "web"
    , clientSecretHash = Just (hashSecret (ClientSecret "s3cret"))
    , clientRedirects = either (const []) pure endpoint
    , clientGrants =
        [ AuthorizationCodeGrantType
        , RefreshTokenGrantType
        , ClientCredentialsGrantType
        ]
    , clientScopes = Scope.fromList ["read", "write"]
    , clientAuthMethod = ClientSecretBasic
    }
 where
  endpoint = parseRedirect "https://client.example/cb"

issuer :: Issuer
issuer = Issuer "http://127.0.0.1"

appliance :: Client
appliance =
  Client
    { clientIdentifier = ClientId "device"
    , clientSecretHash = Nothing
    , clientRedirects = []
    , clientGrants = [DeviceCodeGrantType]
    , clientScopes = Scope.fromList ["read"]
    , clientAuthMethod = NoAuthentication
    }

environment :: IO (Environment App)
environment = do
  clients <- newClientStore [registered, appliance]
  codes <- newCodeStore
  tokens <- newTokenStore
  refresh <- newRefreshStore
  devices <- newDeviceStore
  pure
    Environment
      { environmentClients = clients
      , environmentVault = Vault codes tokens refresh
      , environmentLifetimes = defaultLifetimes
      , environmentConsent = permissive (pure (Just "alice"))
      , environmentDevices = devices
      , environmentLimiter = unlimited
      , environmentIssuer = issuer
      }

withServer :: (Manager -> Port -> IO a) -> IO a
withServer use = withServed (\_ manager port -> use manager port)

withServed :: (Environment App -> Manager -> Port -> IO a) -> IO a
withServed use = do
  built <- environment
  manager <- newManager defaultManagerSettings
  testWithApplication (pure (application built)) (use built manager)

data Answer = Answer
  { answerStatus :: Int
  , answerHeaders :: [(Text, Text)]
  , answerBody :: BL.ByteString
  }

authorize :: Manager -> Port -> Text -> IO Answer
authorize manager port extra = do
  request <- parseRequest (T.unpack (T.pack base <> extra))
  answerOf <$> httpLbs request{redirectCount = 0} manager
 where
  base =
    "http://127.0.0.1:"
      <> show port
      <> "/authorize?response_type=code&client_id=web"
      <> "&redirect_uri=https%3A%2F%2Fclient.example%2Fcb"
      <> "&scope=read&state=xyz&code_challenge="
      <> T.unpack challenge
      <> "&code_challenge_method=S256"

token :: Manager -> Port -> Text -> [(Text, Text)] -> IO Answer
token = flip post "/token"

post :: Manager -> String -> Port -> Text -> [(Text, Text)] -> IO Answer
post manager path port secret fields = do
  request <- parseRequest ("http://127.0.0.1:" <> show port <> path)
  let carried =
        urlEncodedBody
          [(TE.encodeUtf8 k, TE.encodeUtf8 v) | (k, v) <- fields]
          request
  answerOf
    <$> httpLbs
      carried{requestHeaders = basic : requestHeaders carried}
      manager
 where
  basic =
    ( "Authorization"
    , TE.encodeUtf8 ("Basic " <> encodeBase64 (TE.encodeUtf8 pair))
    )
  pair = "web:" <> secret

answerOf :: Response BL.ByteString -> Answer
answerOf response =
  Answer
    { answerStatus = statusCode (responseStatus response)
    , answerHeaders =
        [ (TE.decodeUtf8 (CI.foldedCase name), TE.decodeUtf8 value)
        | (name, value) <- responseHeaders response
        ]
    , answerBody = responseBody response
    }

location :: Answer -> Maybe Text
location = lookup "location" . answerHeaders

parameter :: Text -> Answer -> Maybe Text
parameter name answer = do
  raw <- location answer
  let query = T.drop 1 (T.dropWhile (/= '?') raw)
  lookup name [asPair p | p <- T.splitOn "&" query]
 where
  asPair p = case T.breakOn "=" p of
    (k, v) -> (k, T.drop 1 v)

exchangeFields :: Text -> [(Text, Text)]
exchangeFields code =
  [ ("grant_type", "authorization_code")
  , ("code", code)
  , ("redirect_uri", "https://client.example/cb")
  , ("code_verifier", verifier)
  ]

grantThen
  :: (Manager -> Port -> Text -> IO a) -> IO a
grantThen use = withServer $ \manager port -> do
  granted <- authorize manager port ""
  case parameter "code" granted of
    Nothing -> assertFailure "the authorization answer carried no code"
    Just code -> use manager port code

tests :: TestTree
tests =
  testGroup
    "endpoints"
    [ testGroup
        "authorize"
        [ redirectsWithACode
        , carriesTheState
        , refusesAnUnknownParameter
        , refusesThePlainMethod
        , refusesAnotherEndpoint
        ]
    , testGroup
        "token"
        [ issuesABearerToken
        , keepsCredentialsOutOfCaches
        , refusesAReplay
        , refusesAWrongVerifier
        , refusesAWrongSecret
        ]
    , testGroup "renewal" [renewsTheGrant, refusesASpentRenewal]
    , testGroup
        "direct"
        [grantsToTheClientItself, refusesAWiderDirectScope]
    , testGroup "lifecycle" [looksIntoItsOwnToken, withdrawsItsOwnToken]
    , testGroup "metadata" [describesItself, describesOnlyWhatItServes]
    , testGroup "limit" [refusesTheOverEager]
    , testGroup
        "device"
        [ beginsADeviceGrant
        , withholdsWhileUndecided
        , issuesOnceApproved
        ]
    ]

redirectsWithACode :: TestTree
redirectsWithACode = testCase "consent redirects with a code" $
  withServer $ \manager port -> do
    answer <- authorize manager port ""
    (answerStatus answer, fmap T.null (parameter "code" answer))
      @?= (302, Just False)

carriesTheState :: TestTree
carriesTheState = testCase "the state is carried back" $
  withServer $ \manager port -> do
    answer <- authorize manager port ""
    parameter "state" answer @?= Just "xyz"

refusesAnUnknownParameter :: TestTree
refusesAnUnknownParameter = testCase "an unknown parameter is refused" $
  withServer $ \manager port -> do
    answer <- authorize manager port "&surprise=1"
    (answerStatus answer, fmap responseError (decode (answerBody answer)))
      @?= (400, Just "invalid_request")

refusesThePlainMethod :: TestTree
refusesThePlainMethod = testCase "the plain challenge method is refused" $
  withServer $ \manager port -> do
    answer <- authorize manager port "&code_challenge_method=plain"
    answerStatus answer @?= 400

refusesAnotherEndpoint :: TestTree
refusesAnotherEndpoint = testCase "an unregistered endpoint is refused" $
  withServer $ \manager port -> do
    answer <- authorize manager port "&redirect_uri=https%3A%2F%2Fevil.example"
    answerStatus answer @?= 400

issuesABearerToken :: TestTree
issuesABearerToken = testCase "a code becomes a bearer token" $
  grantThen $ \manager port code -> do
    answer <- token manager port "s3cret" (exchangeFields code)
    let issued = decode (answerBody answer)
    ( answerStatus answer
      , fmap responseTokenType issued
      , fmap responseScope issued
      )
      @?= (200, Just "Bearer", Just (Just "read"))

keepsCredentialsOutOfCaches :: TestTree
keepsCredentialsOutOfCaches = testCase "a token answer is never stored" $
  grantThen $ \manager port code -> do
    answer <- token manager port "s3cret" (exchangeFields code)
    lookup "cache-control" (answerHeaders answer) @?= Just "no-store"

refusesAReplay :: TestTree
refusesAReplay = testCase "a replayed code is refused" $
  grantThen $ \manager port code -> do
    _ <- token manager port "s3cret" (exchangeFields code)
    answer <- token manager port "s3cret" (exchangeFields code)
    (answerStatus answer, fmap responseError (decode (answerBody answer)))
      @?= (400, Just "invalid_grant")

refusesAWrongVerifier :: TestTree
refusesAWrongVerifier = testCase "another verifier is refused" $
  grantThen $ \manager port code -> do
    answer <- token manager port "s3cret" (wrong code)
    (answerStatus answer, fmap responseError (decode (answerBody answer)))
      @?= (400, Just "invalid_grant")
 where
  wrong code =
    [ if k == "code_verifier" then (k, T.replicate 43 "a") else (k, v)
    | (k, v) <- exchangeFields code
    ]

refusesAWrongSecret :: TestTree
refusesAWrongSecret = testCase "a wrong secret is refused" $
  grantThen $ \manager port code -> do
    answer <- token manager port "wrong" (exchangeFields code)
    ( answerStatus answer
      , fmap responseError (decode (answerBody answer))
      , lookup "www-authenticate" (answerHeaders answer)
      )
      @?= (401, Just "invalid_client", Just "Basic realm=\"client\"")

held :: Manager -> Port -> Text -> IO (Text, Text)
held manager port code = do
  answer <- token manager port "s3cret" (exchangeFields code)
  case decode (answerBody answer) of
    Nothing -> assertFailure "the token answer did not decode"
    Just issued ->
      pure
        ( responseAccessToken issued
        , maybe "" id (responseRefreshToken issued)
        )

renewsTheGrant :: TestTree
renewsTheGrant = testCase "a renewal answers with a new token" $
  grantThen $ \manager port code -> do
    (access, renewal) <- held manager port code
    answer <-
      token
        manager
        port
        "s3cret"
        [("grant_type", "refresh_token"), ("refresh_token", renewal)]
    let issued = decode (answerBody answer)
    ( answerStatus answer
      , fmap ((/= access) . responseAccessToken) issued
      , fmap ((/= renewal) . maybe "" id . responseRefreshToken) issued
      )
      @?= (200, Just True, Just True)

refusesASpentRenewal :: TestTree
refusesASpentRenewal = testCase "a spent renewal is refused" $
  grantThen $ \manager port code -> do
    (_, renewal) <- held manager port code
    let fields =
          [("grant_type", "refresh_token"), ("refresh_token", renewal)]
    _ <- token manager port "s3cret" fields
    answer <- token manager port "s3cret" fields
    (answerStatus answer, fmap responseError (decode (answerBody answer)))
      @?= (400, Just "invalid_grant")

looksIntoItsOwnToken :: TestTree
looksIntoItsOwnToken = testCase "a client looks into its own token" $
  grantThen $ \manager port code -> do
    (access, _) <- held manager port code
    answer <- post manager "/introspect" port "s3cret" [("token", access)]
    let seen = decode (answerBody answer)
    (answerStatus answer, fmap introspectedActive seen)
      @?= (200, Just True)

withdrawsItsOwnToken :: TestTree
withdrawsItsOwnToken = testCase "a withdrawn token stops being active" $
  grantThen $ \manager port code -> do
    (access, _) <- held manager port code
    withdrawal <- post manager "/revoke" port "s3cret" [("token", access)]
    answer <- post manager "/introspect" port "s3cret" [("token", access)]
    ( answerStatus withdrawal
      , fmap introspectedActive (decode (answerBody answer))
      )
      @?= (200, Just False)

describesItself :: TestTree
describesItself = testCase "the server describes itself" $
  withServer $ \manager port -> do
    request <-
      parseRequest
        ( "http://127.0.0.1:"
            <> show port
            <> "/.well-known/oauth-authorization-server"
        )
    answer <- answerOf <$> httpLbs request manager
    let document = decode (answerBody answer)
    ( answerStatus answer
      , fmap metadataIssuer document
      , fmap metadataChallengeMethods document
      )
      @?= (200, Just "http://127.0.0.1", Just ["S256"])

describesOnlyWhatItServes :: TestTree
describesOnlyWhatItServes = testCase "what is described is what is served" $
  withServer $ \manager port -> do
    request <-
      parseRequest
        ( "http://127.0.0.1:"
            <> show port
            <> "/.well-known/oauth-authorization-server"
        )
    answer <- answerOf <$> httpLbs request manager
    case decode (answerBody answer) of
      Nothing -> assertFailure "the document did not decode"
      Just document ->
        map (suffixOf (metadataIssuer document)) (endpointsOf document)
          @?= ["/authorize", "/token", "/introspect", "/revoke"]
 where
  endpointsOf d =
    [ metadataAuthorizationEndpoint d
    , metadataTokenEndpoint d
    , metadataIntrospectionEndpoint d
    , metadataRevocationEndpoint d
    ]
  suffixOf issuer' = maybe "" id . T.stripPrefix issuer'

grantsToTheClientItself :: TestTree
grantsToTheClientItself = testCase "a client may ask on its own behalf" $
  withServer $ \manager port -> do
    answer <-
      token
        manager
        port
        "s3cret"
        [("grant_type", "client_credentials"), ("scope", "read")]
    let issued = decode (answerBody answer)
    ( answerStatus answer
      , fmap responseScope issued
      , fmap responseRefreshToken issued
      )
      @?= (200, Just (Just "read"), Just Nothing)

refusesAWiderDirectScope :: TestTree
refusesAWiderDirectScope = testCase "a wider scope is refused" $
  withServer $ \manager port -> do
    answer <-
      token
        manager
        port
        "s3cret"
        [("grant_type", "client_credentials"), ("scope", "admin")]
    (answerStatus answer, fmap responseError (decode (answerBody answer)))
      @?= (400, Just "invalid_scope")

plainPost :: Manager -> String -> Port -> [(Text, Text)] -> IO Answer
plainPost manager path port fields = do
  request <- parseRequest ("http://127.0.0.1:" <> show port <> path)
  answerOf
    <$> httpLbs
      ( urlEncodedBody
          [(TE.encodeUtf8 k, TE.encodeUtf8 v) | (k, v) <- fields]
          request
      )
      manager

beginsADeviceGrant :: TestTree
beginsADeviceGrant = testCase "a device is given something to show" $
  withServer $ \manager port -> do
    answer <-
      plainPost manager "/device_authorization" port [("client_id", "device")]
    let begun = decode (answerBody answer)
    ( answerStatus answer
      , fmap (T.length . deviceResponseUserCode) begun
      , fmap deviceResponseInterval begun
      )
      @?= (200, Just 9, Just 5)

withholdsWhileUndecided :: TestTree
withholdsWhileUndecided = testCase "an undecided grant is withheld" $
  withServer $ \manager port -> do
    begun <- plainPost manager "/device_authorization" port [("client_id", "device")]
    case decode (answerBody begun) of
      Nothing -> assertFailure "the device answer did not decode"
      Just device -> do
        answer <- pollFor manager port (deviceResponseCode device)
        (answerStatus answer, fmap responseError (decode (answerBody answer)))
          @?= (400, Just "authorization_pending")

issuesOnceApproved :: TestTree
issuesOnceApproved = testCase "an approved grant becomes a token" $
  withServed $ \built manager port -> do
    begun <- plainPost manager "/device_authorization" port [("client_id", "device")]
    case decode (answerBody begun) of
      Nothing -> assertFailure "the device answer did not decode"
      Just device -> do
        _ <-
          inIO
            ( decideDevice
                (environmentDevices built)
                (UserCode (deviceResponseUserCode device))
                (DeviceApproved "alice")
            )
        answer <- pollFor manager port (deviceResponseCode device)
        ( answerStatus answer
          , fmap responseScope (decode (answerBody answer))
          )
          @?= (200, Just (Just "read"))

inIO :: App a -> IO a
inIO action = do
  outcome <- runHandler (runApp action)
  either (assertFailure . show) pure outcome

pollFor :: Manager -> Port -> Text -> IO Answer
pollFor manager port code =
  plainPost
    manager
    "/token"
    port
    [ ("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
    , ("device_code", code)
    , ("client_id", "device")
    ]

refusesTheOverEager :: TestTree
refusesTheOverEager = testCase "a caller that asks too often is refused" $ do
  built <- environment
  limiter <- newFixedWindow 1 (Seconds 60)
  manager <- newManager defaultManagerSettings
  testWithApplication
    (pure (application built{environmentLimiter = limiter}))
    $ \port -> do
      _ <- token manager port "s3cret" [("grant_type", "client_credentials")]
      answer <- token manager port "s3cret" [("grant_type", "client_credentials")]
      ( answerStatus answer
        , lookup "retry-after" (answerHeaders answer)
        , fmap responseError (decode (answerBody answer))
        )
        @?= (429, Just "60", Just "temporarily_unavailable")
