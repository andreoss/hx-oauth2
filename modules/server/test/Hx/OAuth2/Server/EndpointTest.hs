module Hx.OAuth2.Server.EndpointTest (tests) where

import Control.Monad (void)
import Data.Aeson (Value (..), decode, decodeStrict, encode, object, (.=))
import Data.Aeson.Key qualified as Key
import Data.Aeson.KeyMap qualified as KeyMap
import Data.ByteString.Char8 qualified as BC
import Data.ByteString.Lazy qualified as BL
import Data.CaseInsensitive (CI)
import Data.CaseInsensitive qualified as CI
import Data.Foldable (toList)
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Time.Clock.POSIX (getPOSIXTime)
import Hx.OAuth2.Core.Client (
  AuthMethod (..),
  Client (..),
  GrantType (..),
 )
import Hx.OAuth2.Core.Redirect (parseRedirect)
import Hx.OAuth2.Core.Scope qualified as Scope
import Hx.OAuth2.Core.Time (Seconds (..), defaultLifetimes)
import Hx.OAuth2.Core.Types (
  ClientId (..),
  ClientSecret (..),
  Issuer (..),
  UserCode (..),
 )
import Hx.OAuth2.Http.Wire (
  DeviceResponse (..),
  ErrorResponse (..),
  HealthResponse (..),
  IntrospectionResponse (..),
  Metadata (..),
  PushedResponse (..),
  RegistrationResponse (..),
  ResourceMetadata (..),
  TokenResponse (..),
 )
import Hx.OAuth2.Jose.Base64 (decodeBase64Url, encodeBase64)
import Hx.OAuth2.Jose.Digest (hashSecret)
import Hx.OAuth2.Jose.Keys (SigningKey, keySetOf, publishedKey)
import Hx.OAuth2.Jose.Sign (generateSigningKey, signCompactWith)
import Hx.OAuth2.Server.Audit (silent)
import Hx.OAuth2.Server.Consent (permissive)
import Hx.OAuth2.Server.Dpop (newReplayCache)
import Hx.OAuth2.Server.Health (healthy)
import Hx.OAuth2.Server.Http (Environment (..))
import Hx.OAuth2.Server.Limit (newFixedWindow, unlimited)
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
  RequestBody (..),
  Response (..),
  defaultManagerSettings,
  httpLbs,
  newManager,
  parseRequest,
  urlEncodedBody,
 )
import Network.HTTP.Types (statusCode)
import Network.Wai.Handler.Warp (Port, testWithApplication)
import Servant (runHandler)
import Test.Tasty (TestTree, testGroup, withResource)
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
    , clientLifetimes = Nothing
    , clientKeys = []
    , clientSharedSecret = Nothing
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
    , clientLifetimes = Nothing
    , clientKeys = []
    , clientSharedSecret = Nothing
    }

environment :: SigningKey -> IO (Environment App)
environment key = do
  clients <- newClientStore [registered, appliance]
  codes <- newCodeStore
  tokens <- newTokenStore
  refresh <- newRefreshStore
  devices <- newDeviceStore
  proofs <- newReplayCache (Seconds 300)
  pushed <- newRequestStore
  pure
    Environment
      { environmentClients = clients
      , environmentVault = Vault codes tokens refresh (signed key) issuer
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
      , environmentIssuer = issuer
      , environmentScopes = Scope.fromList ["read", "write"]
      , environmentVerification = verificationAddress
      }

verificationAddress :: Text
verificationAddress = "https://elsewhere.example/enter"

withServer :: IO SigningKey -> (Manager -> Port -> IO a) -> IO a
withServer key use = withServed key (\_ manager port -> use manager port)

withServed
  :: IO SigningKey -> (Environment App -> Manager -> Port -> IO a) -> IO a
withServed key use = do
  built <- environment =<< key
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
post manager path port secret = postWith manager path port secret []

postWith
  :: Manager
  -> String
  -> Port
  -> Text
  -> [(CI BC.ByteString, BC.ByteString)]
  -> [(Text, Text)]
  -> IO Answer
postWith manager path port secret extra fields = do
  request <- parseRequest ("http://127.0.0.1:" <> show port <> path)
  let carried =
        urlEncodedBody
          [(TE.encodeUtf8 k, TE.encodeUtf8 v) | (k, v) <- fields]
          request
  answerOf
    <$> httpLbs
      carried{requestHeaders = basic : extra <> requestHeaders carried}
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
  :: IO SigningKey -> (Manager -> Port -> Text -> IO a) -> IO a
grantThen key use = withServer key $ \manager port -> do
  granted <- authorize manager port ""
  case parameter "code" granted of
    Nothing -> assertFailure "the authorization answer carried no code"
    Just code -> use manager port code

tests :: TestTree
tests =
  withResource (generateSigningKey 256 "test" RS256) (const (pure ())) $ \key ->
    testGroup
      "endpoints"
      [ testGroup
          "authorize"
          [ redirectsWithACode key
          , carriesTheState key
          , refusesAnUnknownParameter key
          , refusesThePlainMethod key
          , refusesAnotherEndpoint key
          ]
      , testGroup
          "token"
          [ issuesABearerToken key
          , keepsCredentialsOutOfCaches key
          , refusesAReplay key
          , refusesAWrongVerifier key
          , refusesAWrongSecret key
          ]
      , testGroup "renewal" [renewsTheGrant key, refusesASpentRenewal key]
      , testGroup
          "direct"
          [grantsToTheClientItself key, refusesAWiderDirectScope key]
      , testGroup "lifecycle" [looksIntoItsOwnToken key, withdrawsItsOwnToken key]
      , testGroup
          "metadata"
          [ describesItself key
          , describesOnlyWhatItServes key
          , describesTheScopesItHonours key
          , describesTheIssuerItNames key
          ]
      , testGroup "health" [answersAboutItsHealth key, carriesTheCorrelation key]
      , testGroup "resource" [describesTheResource key]
      , testGroup
          "details"
          [carriesAuthorizationDetails key, refusesMalformedDetails key]
      , testGroup "limit" [refusesTheOverEager key]
      , testGroup
          "profile"
          [ signsTheAccessToken key
          , boundsTheAudience key
          , publishesTheKeySet key
          , namesTheSigningKey key
          , servesWhatItAdvertises key
          ]
      , testGroup
          "pushed"
          [ pushesARequest key
          , sendsTheUserWithAPushedRequest key
          , refusesASpentPushedRequest key
          , refusesExtraWithAPushedRequest key
          ]
      , testGroup
          "registration"
          [ registersAClient key
          , refusesABadEndpointOnRegistration key
          , readsAndWithdrawsItsRegistration key
          , replacesItsRegistration key
          , refusesAnotherRegistrationToken key
          ]
      , testGroup
          "possession"
          [bindsTheTokenToAProof key, refusesAReplayedProof key]
      , testGroup
          "device"
          [ beginsADeviceGrant key
          , namesTheVerificationAddressItWasGiven key
          , withholdsWhileUndecided key
          , issuesOnceApproved key
          ]
      ]

redirectsWithACode :: IO SigningKey -> TestTree
redirectsWithACode key = testCase "consent redirects with a code" $
  withServer key $ \manager port -> do
    answer <- authorize manager port ""
    (answerStatus answer, fmap T.null (parameter "code" answer))
      @?= (302, Just False)

carriesTheState :: IO SigningKey -> TestTree
carriesTheState key = testCase "the state is carried back" $
  withServer key $ \manager port -> do
    answer <- authorize manager port ""
    parameter "state" answer @?= Just "xyz"

refusesAnUnknownParameter :: IO SigningKey -> TestTree
refusesAnUnknownParameter key = testCase "an unknown parameter is refused" $
  withServer key $ \manager port -> do
    answer <- authorize manager port "&surprise=1"
    (answerStatus answer, fmap responseError (decode (answerBody answer)))
      @?= (400, Just "invalid_request")

refusesThePlainMethod :: IO SigningKey -> TestTree
refusesThePlainMethod key = testCase "the plain challenge method is refused" $
  withServer key $ \manager port -> do
    answer <- authorize manager port "&code_challenge_method=plain"
    answerStatus answer @?= 400

refusesAnotherEndpoint :: IO SigningKey -> TestTree
refusesAnotherEndpoint key = testCase "an unregistered endpoint is refused" $
  withServer key $ \manager port -> do
    answer <- authorize manager port "&redirect_uri=https%3A%2F%2Fevil.example"
    answerStatus answer @?= 400

issuesABearerToken :: IO SigningKey -> TestTree
issuesABearerToken key = testCase "a code becomes a bearer token" $
  grantThen key $ \manager port code -> do
    answer <- token manager port "s3cret" (exchangeFields code)
    let issued = decode (answerBody answer)
    ( answerStatus answer
      , fmap responseTokenType issued
      , fmap responseScope issued
      )
      @?= (200, Just "Bearer", Just (Just "read"))

keepsCredentialsOutOfCaches :: IO SigningKey -> TestTree
keepsCredentialsOutOfCaches key = testCase "a token answer is never stored" $
  grantThen key $ \manager port code -> do
    answer <- token manager port "s3cret" (exchangeFields code)
    lookup "cache-control" (answerHeaders answer) @?= Just "no-store"

refusesAReplay :: IO SigningKey -> TestTree
refusesAReplay key = testCase "a replayed code is refused" $
  grantThen key $ \manager port code -> do
    _ <- token manager port "s3cret" (exchangeFields code)
    answer <- token manager port "s3cret" (exchangeFields code)
    (answerStatus answer, fmap responseError (decode (answerBody answer)))
      @?= (400, Just "invalid_grant")

refusesAWrongVerifier :: IO SigningKey -> TestTree
refusesAWrongVerifier key = testCase "another verifier is refused" $
  grantThen key $ \manager port code -> do
    answer <- token manager port "s3cret" (wrong code)
    (answerStatus answer, fmap responseError (decode (answerBody answer)))
      @?= (400, Just "invalid_grant")
 where
  wrong code =
    [ if k == "code_verifier" then (k, T.replicate 43 "a") else (k, v)
    | (k, v) <- exchangeFields code
    ]

refusesAWrongSecret :: IO SigningKey -> TestTree
refusesAWrongSecret key = testCase "a wrong secret is refused" $
  grantThen key $ \manager port code -> do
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
        , fromMaybe "" (responseRefreshToken issued)
        )

renewsTheGrant :: IO SigningKey -> TestTree
renewsTheGrant key = testCase "a renewal answers with a new token" $
  grantThen key $ \manager port code -> do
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
      , fmap ((/= renewal) . fromMaybe "" . responseRefreshToken) issued
      )
      @?= (200, Just True, Just True)

refusesASpentRenewal :: IO SigningKey -> TestTree
refusesASpentRenewal key = testCase "a spent renewal is refused" $
  grantThen key $ \manager port code -> do
    (_, renewal) <- held manager port code
    let fields =
          [("grant_type", "refresh_token"), ("refresh_token", renewal)]
    _ <- token manager port "s3cret" fields
    answer <- token manager port "s3cret" fields
    (answerStatus answer, fmap responseError (decode (answerBody answer)))
      @?= (400, Just "invalid_grant")

looksIntoItsOwnToken :: IO SigningKey -> TestTree
looksIntoItsOwnToken key = testCase "a client looks into its own token" $
  grantThen key $ \manager port code -> do
    (access, _) <- held manager port code
    answer <- post manager "/introspect" port "s3cret" [("token", access)]
    let seen = decode (answerBody answer)
    (answerStatus answer, fmap introspectedActive seen)
      @?= (200, Just True)

withdrawsItsOwnToken :: IO SigningKey -> TestTree
withdrawsItsOwnToken key = testCase "a withdrawn token stops being active" $
  grantThen key $ \manager port code -> do
    (access, _) <- held manager port code
    withdrawal <- post manager "/revoke" port "s3cret" [("token", access)]
    answer <- post manager "/introspect" port "s3cret" [("token", access)]
    ( answerStatus withdrawal
      , fmap introspectedActive (decode (answerBody answer))
      )
      @?= (200, Just False)

documented :: (Maybe Metadata -> IO ()) -> IO SigningKey -> TestTree
documented judge key = testCase "the server describes itself" $
  withServer key $ \manager port -> do
    request <-
      parseRequest
        ( "http://127.0.0.1:"
            <> show port
            <> "/.well-known/oauth-authorization-server"
        )
    answer <- answerOf <$> httpLbs request manager
    judge (decode (answerBody answer))

describesItself :: IO SigningKey -> TestTree
describesItself key = testCase "the server describes itself" $
  withServer key $ \manager port -> do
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

describesTheScopesItHonours :: IO SigningKey -> TestTree
describesTheScopesItHonours = documented $ \document ->
  fmap metadataScopes document @?= Just ["read", "write"]

describesTheIssuerItNames :: IO SigningKey -> TestTree
describesTheIssuerItNames = documented $ \document ->
  fmap metadataIssuerParameter document @?= Just True

describesOnlyWhatItServes :: IO SigningKey -> TestTree
describesOnlyWhatItServes key = testCase "what is described is what is served" $
  withServer key $ \manager port -> do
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
  suffixOf issuer' = fromMaybe "" . T.stripPrefix issuer'

grantsToTheClientItself :: IO SigningKey -> TestTree
grantsToTheClientItself key = testCase "a client may ask on its own behalf" $
  withServer key $ \manager port -> do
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

refusesAWiderDirectScope :: IO SigningKey -> TestTree
refusesAWiderDirectScope key = testCase "a wider scope is refused" $
  withServer key $ \manager port -> do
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

beginsADeviceGrant :: IO SigningKey -> TestTree
beginsADeviceGrant key = testCase "a device is given something to show" $
  withServer key $ \manager port -> do
    answer <-
      plainPost manager "/device_authorization" port [("client_id", "device")]
    let begun = decode (answerBody answer)
    ( answerStatus answer
      , fmap (T.length . deviceResponseUserCode) begun
      , fmap deviceResponseInterval begun
      )
      @?= (200, Just 9, Just 5)

namesTheVerificationAddressItWasGiven :: IO SigningKey -> TestTree
namesTheVerificationAddressItWasGiven key =
  testCase "the address a device sends its user to is the one given" $
    withServer key $ \manager port -> do
      answer <-
        plainPost manager "/device_authorization" port [("client_id", "device")]
      let begun = decode (answerBody answer)
      ( fmap deviceResponseVerification begun
        , fmap
            (T.isPrefixOf (verificationAddress <> "?") . deviceResponseVerificationComplete)
            begun
        )
        @?= (Just verificationAddress, Just True)

withholdsWhileUndecided :: IO SigningKey -> TestTree
withholdsWhileUndecided key = testCase "an undecided grant is withheld" $
  withServer key $ \manager port -> do
    begun <-
      plainPost manager "/device_authorization" port [("client_id", "device")]
    case decode (answerBody begun) of
      Nothing -> assertFailure "the device answer did not decode"
      Just device -> do
        answer <- pollFor manager port (deviceResponseCode device)
        (answerStatus answer, fmap responseError (decode (answerBody answer)))
          @?= (400, Just "authorization_pending")

issuesOnceApproved :: IO SigningKey -> TestTree
issuesOnceApproved key = testCase "an approved grant becomes a token" $
  withServed key $ \built manager port -> do
    begun <-
      plainPost manager "/device_authorization" port [("client_id", "device")]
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

refusesTheOverEager :: IO SigningKey -> TestTree
refusesTheOverEager key = testCase "a caller that asks too often is refused" $ do
  built <- environment =<< key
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

partsOf :: Text -> Maybe (Value, Value)
partsOf compact = case T.splitOn "." compact of
  [header, payload, _] -> do
    described <- either (const Nothing) Just (decodeBase64Url header)
    claimed <- either (const Nothing) Just (decodeBase64Url payload)
    (,) <$> decodeStrict described <*> decodeStrict claimed
  _ -> Nothing

member :: Text -> Value -> Maybe Value
member name (Object members) = KeyMap.lookup (Key.fromText name) members
member _ _ = Nothing

signsTheAccessToken :: IO SigningKey -> TestTree
signsTheAccessToken key = testCase "the access token is a signed token" $
  grantThen key $ \manager port code -> do
    (access, _) <- held manager port code
    case partsOf access of
      Nothing -> assertFailure "the token is not a compact signature"
      Just (header, claims) ->
        ( member "typ" header
        , member "alg" header
        , member "iss" claims
        , member "client_id" claims
        )
          @?= ( Just (String "at+jwt")
              , Just (String "RS256")
              , Just (String "http://127.0.0.1")
              , Just (String "web")
              )

boundsTheAudience :: IO SigningKey -> TestTree
boundsTheAudience key = testCase "the token always names an audience" $
  grantThen key $ \manager port code -> do
    (access, _) <- held manager port code
    fmap (member "aud" . snd) (partsOf access)
      @?= Just (Just (Array (pure (String "http://127.0.0.1"))))

publishesTheKeySet :: IO SigningKey -> TestTree
publishesTheKeySet key = testCase "the key set is served as such" $
  withServer key $ \manager port -> do
    answer <- get' manager port "/jwks"
    ( answerStatus answer
      , lookup "content-type" (answerHeaders answer)
      , fmap (fmap length . keysOf) (decode (answerBody answer))
      )
      @?= (200, Just "application/jwk-set+json", Just (Just 1))
 where
  keysOf document = case member "keys" document of
    Just (Array entries) -> Just (toList entries)
    _ -> Nothing

namesTheSigningKey :: IO SigningKey -> TestTree
namesTheSigningKey key = testCase "the set holds the key that signed" $
  grantThen key $ \manager port code -> do
    (access, _) <- held manager port code
    answer <- get' manager port "/jwks"
    let published = decode (answerBody answer) >>= firstKey
        signedBy = fmap (member "kid" . fst) (partsOf access)
    (signedBy, fmap (member "kid") published)
      @?= (Just (Just (String "test")), Just (Just (String "test")))
 where
  firstKey document = case member "keys" document of
    Just (Array entries) -> case toList entries of
      first' : _ -> Just first'
      [] -> Nothing
    _ -> Nothing

servesWhatItAdvertises :: IO SigningKey -> TestTree
servesWhatItAdvertises key = testCase "the advertised key set is the served one" $
  withServer key $ \manager port -> do
    described <- get' manager port "/.well-known/oauth-authorization-server"
    case decode (answerBody described) of
      Nothing -> assertFailure "the document did not decode"
      Just document -> do
        let advertised = metadataKeysUri document
            path = T.drop (T.length (metadataIssuer document)) advertised
        answer <- get' manager port (T.unpack path)
        answerStatus answer @?= 200

get' :: Manager -> Port -> String -> IO Answer
get' manager port path = do
  request <- parseRequest ("http://127.0.0.1:" <> show port <> path)
  answerOf <$> httpLbs request manager

proofFor :: SigningKey -> Int -> Text -> Text
proofFor key issued identifier =
  case signCompactWith key "dpop+jwt" ["jwk" .= publishedKey key] claims of
    Left _ -> ""
    Right compact -> compact
 where
  claims =
    object
      [ "jti" .= identifier
      , "htm" .= ("POST" :: Text)
      , "htu" .= ("http://127.0.0.1/token" :: Text)
      , "iat" .= issued
      ]

bindsTheTokenToAProof :: IO SigningKey -> TestTree
bindsTheTokenToAProof key = testCase "a proof binds the token to its key" $
  grantThen key $ \manager port code -> do
    held' <- key
    at <- truncate <$> getPOSIXTime
    answer <-
      postWith
        manager
        "/token"
        port
        "s3cret"
        [("DPoP", TE.encodeUtf8 (proofFor held' at "endpoint-one"))]
        (exchangeFields code)
    let issued = decode (answerBody answer)
        bound = issued >>= partsOf . responseAccessToken >>= member "cnf" . snd
    ( answerStatus answer
      , fmap responseTokenType issued
      , void bound
      )
      @?= (200, Just "DPoP", Just ())

refusesAReplayedProof :: IO SigningKey -> TestTree
refusesAReplayedProof key = testCase "a proof is not accepted twice" $
  grantThen key $ \manager port code -> do
    held' <- key
    at <- truncate <$> getPOSIXTime
    let proof = [("DPoP", TE.encodeUtf8 (proofFor held' at "endpoint-two"))]
    _ <- postWith manager "/token" port "s3cret" proof (exchangeFields code)
    answer <- postWith manager "/token" port "s3cret" proof (exchangeFields code)
    (answerStatus answer, fmap responseError (decode (answerBody answer)))
      @?= (400, Just "invalid_dpop_proof")

postJson :: Manager -> String -> Port -> Value -> [(Text, Text)] -> IO Answer
postJson manager path port document extra = do
  request <- parseRequest ("http://127.0.0.1:" <> show port <> path)
  answerOf
    <$> httpLbs
      request
        { method = "POST"
        , requestBody = RequestBodyLBS (encode document)
        , requestHeaders =
            ("Content-Type", "application/json")
              : [(CI.mk (TE.encodeUtf8 k), TE.encodeUtf8 v) | (k, v) <- extra]
        }
      manager

registersAClient :: IO SigningKey -> TestTree
registersAClient key = testCase "a client may register itself" $
  withServer key $ \manager port -> do
    answer <-
      postJson
        manager
        "/register"
        port
        ( object
            [ "redirect_uris" .= (["https://new.example/cb"] :: [Text])
            , "grant_types" .= (["authorization_code"] :: [Text])
            , "scope" .= ("read" :: Text)
            ]
        )
        []
    let enrolled = decode (answerBody answer)
    ( answerStatus answer
      , fmap (T.null . registeredClientId) enrolled
      , fmap (fmap T.null . registeredAccess) enrolled
      )
      @?= (201, Just False, Just (Just False))

refusesABadEndpointOnRegistration :: IO SigningKey -> TestTree
refusesABadEndpointOnRegistration key =
  testCase "a registration with an unusable endpoint is refused" $
    withServer key $ \manager port -> do
      answer <-
        postJson
          manager
          "/register"
          port
          ( object
              [ "redirect_uris" .= (["http://new.example/cb"] :: [Text])
              , "grant_types" .= (["authorization_code"] :: [Text])
              ]
          )
          []
      ( answerStatus answer
        , fmap responseError (decode (answerBody answer))
        )
        @?= (400, Just "invalid_redirect_uri")

readsAndWithdrawsItsRegistration :: IO SigningKey -> TestTree
readsAndWithdrawsItsRegistration key =
  testCase "a client reads then withdraws its registration" $
    withServer key $ \manager port -> do
      made <-
        postJson
          manager
          "/register"
          port
          ( object
              [ "redirect_uris" .= (["https://new.example/cb"] :: [Text])
              , "grant_types" .= (["client_credentials"] :: [Text])
              ]
          )
          []
      case decode (answerBody made) of
        Nothing -> assertFailure "the registration did not decode"
        Just enrolled -> do
          let identifier = T.unpack (registeredClientId enrolled)
              bearer =
                [("Authorization", "Bearer " <> fromMaybe "" (registeredAccess enrolled))]
          readBack <- getWith manager port ("/register/" <> identifier) bearer
          gone <- deleteWith manager port ("/register/" <> identifier) bearer
          after <- getWith manager port ("/register/" <> identifier) bearer
          (answerStatus readBack, answerStatus gone, answerStatus after)
            @?= (200, 204, 401)

refusesAnotherRegistrationToken :: IO SigningKey -> TestTree
refusesAnotherRegistrationToken key =
  testCase "another token may not read a registration" $
    withServer key $ \manager port -> do
      made <-
        postJson
          manager
          "/register"
          port
          ( object
              ["grant_types" .= (["client_credentials"] :: [Text])]
          )
          []
      case decode (answerBody made) of
        Nothing -> assertFailure "the registration did not decode"
        Just enrolled -> do
          answer <-
            getWith
              manager
              port
              ("/register/" <> T.unpack (registeredClientId enrolled))
              [("Authorization", "Bearer nothing")]
          answerStatus answer @?= 401

getWith :: Manager -> Port -> String -> [(Text, Text)] -> IO Answer
getWith manager port path extra = do
  request <- parseRequest ("http://127.0.0.1:" <> show port <> path)
  answerOf
    <$> httpLbs
      request
        { redirectCount = 0
        , requestHeaders =
            [(CI.mk (TE.encodeUtf8 k), TE.encodeUtf8 v) | (k, v) <- extra]
        }
      manager

deleteWith :: Manager -> Port -> String -> [(Text, Text)] -> IO Answer
deleteWith manager port path extra = do
  request <- parseRequest ("http://127.0.0.1:" <> show port <> path)
  answerOf
    <$> httpLbs
      request
        { method = "DELETE"
        , requestHeaders =
            [(CI.mk (TE.encodeUtf8 k), TE.encodeUtf8 v) | (k, v) <- extra]
        }
      manager

pushesARequest :: IO SigningKey -> TestTree
pushesARequest key = testCase "a pushed request is answered with a uri" $
  withServer key $ \manager port -> do
    answer <- post manager "/par" port "s3cret" authorizationFields
    let accepted = decode (answerBody answer)
    ( answerStatus answer
      , fmap
          (T.isPrefixOf "urn:ietf:params:oauth:request_uri:" . pushedResponseUri)
          accepted
      )
      @?= (201, Just True)

sendsTheUserWithAPushedRequest :: IO SigningKey -> TestTree
sendsTheUserWithAPushedRequest key =
  testCase "the pushed request drives the authorization" $
    withServer key $ \manager port -> do
      pushedAnswer <- post manager "/par" port "s3cret" authorizationFields
      case decode (answerBody pushedAnswer) of
        Nothing -> assertFailure "the pushed answer did not decode"
        Just accepted -> do
          answer <-
            getWith
              manager
              port
              ( "/authorize?client_id=web&request_uri="
                  <> T.unpack (escaped (pushedResponseUri accepted))
              )
              []
          (answerStatus answer, fmap T.null (parameter "code" answer))
            @?= (302, Just False)

refusesASpentPushedRequest :: IO SigningKey -> TestTree
refusesASpentPushedRequest key = testCase "a pushed request is used once" $
  withServer key $ \manager port -> do
    pushedAnswer <- post manager "/par" port "s3cret" authorizationFields
    case decode (answerBody pushedAnswer) of
      Nothing -> assertFailure "the pushed answer did not decode"
      Just accepted -> do
        let target =
              "/authorize?client_id=web&request_uri="
                <> T.unpack (escaped (pushedResponseUri accepted))
        _ <- getWith manager port target []
        answer <- getWith manager port target []
        answerStatus answer @?= 400

refusesExtraWithAPushedRequest :: IO SigningKey -> TestTree
refusesExtraWithAPushedRequest key =
  testCase "nothing else may ride with a pushed request" $
    withServer key $ \manager port -> do
      pushedAnswer <- post manager "/par" port "s3cret" authorizationFields
      case decode (answerBody pushedAnswer) of
        Nothing -> assertFailure "the pushed answer did not decode"
        Just accepted -> do
          answer <-
            getWith
              manager
              port
              ( "/authorize?client_id=web&scope=read&request_uri="
                  <> T.unpack (escaped (pushedResponseUri accepted))
              )
              []
          answerStatus answer @?= 400

authorizationFields :: [(Text, Text)]
authorizationFields =
  [ ("response_type", "code")
  , ("client_id", "web")
  , ("redirect_uri", "https://client.example/cb")
  , ("scope", "read")
  , ("state", "xyz")
  , ("code_challenge", challenge)
  , ("code_challenge_method", "S256")
  ]

escaped :: Text -> Text
escaped = T.concatMap replace'
 where
  replace' c
    | c == ':' = "%3A"
    | otherwise = T.singleton c

answersAboutItsHealth :: IO SigningKey -> TestTree
answersAboutItsHealth key = testCase "the server says whether it can answer" $
  withServer key $ \manager port -> do
    answer <- get' manager port "/health"
    (answerStatus answer, fmap healthReady (decode (answerBody answer)))
      @?= (200, Just True)

describesTheResource :: IO SigningKey -> TestTree
describesTheResource key = testCase "the guarded resource is described" $
  withServer key $ \manager port -> do
    answer <- get' manager port "/.well-known/oauth-protected-resource"
    let document = decode (answerBody answer)
    ( answerStatus answer
      , fmap resourceAuthorizationServers document
      , fmap resourceBearerMethods document
      )
      @?= (200, Just ["http://127.0.0.1"], Just ["header"])

carriesTheCorrelation :: IO SigningKey -> TestTree
carriesTheCorrelation key = testCase "an identifier is carried back" $
  withServer key $ \manager port -> do
    answer <- getWith manager port "/health" [("X-Request-Id", "one")]
    lookup "x-request-id" (answerHeaders answer) @?= Just "one"

replacesItsRegistration :: IO SigningKey -> TestTree
replacesItsRegistration key = testCase "a client replaces what it registered" $
  withServer key $ \manager port -> do
    made <-
      postJson
        manager
        "/register"
        port
        ( object
            [ "redirect_uris" .= (["https://new.example/cb"] :: [Text])
            , "grant_types" .= (["authorization_code"] :: [Text])
            ]
        )
        []
    case decode (answerBody made) of
      Nothing -> assertFailure "the registration did not decode"
      Just enrolled -> do
        let bearer =
              [("Authorization", "Bearer " <> fromMaybe "" (registeredAccess enrolled))]
        answer <-
          putJson
            manager
            ("/register/" <> T.unpack (registeredClientId enrolled))
            port
            ( object
                [ "redirect_uris" .= (["https://other.example/cb"] :: [Text])
                , "grant_types" .= (["client_credentials"] :: [Text])
                ]
            )
            bearer
        ( answerStatus answer
          , fmap registeredRedirectUris (decode (answerBody answer))
          , fmap registeredGrantTypes (decode (answerBody answer))
          )
          @?= (200, Just ["https://other.example/cb"], Just ["client_credentials"])

putJson :: Manager -> String -> Port -> Value -> [(Text, Text)] -> IO Answer
putJson manager path port document extra = do
  request <- parseRequest ("http://127.0.0.1:" <> show port <> path)
  answerOf
    <$> httpLbs
      request
        { method = "PUT"
        , requestBody = RequestBodyLBS (encode document)
        , requestHeaders =
            ("Content-Type", "application/json")
              : [(CI.mk (TE.encodeUtf8 k), TE.encodeUtf8 v) | (k, v) <- extra]
        }
      manager

carriesAuthorizationDetails :: IO SigningKey -> TestTree
carriesAuthorizationDetails key =
  testCase "details asked for are bound and carried" $
    withServer key $ \manager port -> do
      granted <- authorize manager port ("&authorization_details=" <> asked)
      case parameter "code" granted of
        Nothing -> assertFailure "the answer carried no code"
        Just code -> do
          answer <- token manager port "s3cret" (exchangeFields code)
          case decode (answerBody answer) of
            Nothing -> assertFailure "the token answer did not decode"
            Just issued -> do
              let bound =
                    partsOf (responseAccessToken issued)
                      >>= member "authorization_details" . snd
              seen <-
                post
                  manager
                  "/introspect"
                  port
                  "s3cret"
                  [("token", responseAccessToken issued)]
              ( void bound
                , fmap (void . introspectedDetails) (decode (answerBody seen))
                )
                @?= (Just (), Just (Just ()))
 where
  asked = "%5B%7B%22type%22%3A%22payment%22%7D%5D"

refusesMalformedDetails :: IO SigningKey -> TestTree
refusesMalformedDetails key = testCase "details that are not a list are refused" $
  withServer key $ \manager port -> do
    answer <- authorize manager port "&authorization_details=%7B%7D"
    (answerStatus answer, fmap responseError (decode (answerBody answer)))
      @?= (400, Just "invalid_authorization_details")
