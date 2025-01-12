module Hx.OAuth2.Client.RequestTest (tests) where

import Data.Either (fromRight)
import Data.Text (Text)
import Data.Text qualified as T
import Hx.OAuth2.Client.Endpoints (
  Endpoints (..),
  endpointsOf,
  endpointsUnder,
 )
import Hx.OAuth2.Client.Request
import Hx.OAuth2.Core.Scope qualified as Scope
import Hx.OAuth2.Core.Types (
  ClientId (..),
  ClientSecret (..),
  CodeVerifier (..),
  Issuer (..),
  Sensitive (..),
  StateValue (..),
 )
import Hx.OAuth2.Http.Wire (Metadata (..))
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, testCase, (@?=))

endpoints :: Endpoints
endpoints = endpointsUnder "https://issuer.example"

verifier :: CodeVerifier
verifier = CodeVerifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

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

returned :: [(Text, Text)]
returned =
  [ ("code", "the-code")
  , ("state", "xyz")
  , ("iss", "https://issuer.example")
  ]

tests :: TestTree
tests =
  testGroup
    "client requests"
    [ testGroup
        "authorization"
        [ commitsToTheProofKey
        , namesTheClient
        , carriesTheState
        , carriesTheScope
        ]
    , endpointTests
    , testGroup
        "credentials"
        [ carriesTheSecretInTheHeader
        , carriesTheSecretInTheBody
        , carriesNothingWhenPublic
        ]
    , testGroup
        "return"
        [ acceptsWhatIsOurs
        , refusesAnotherState
        , refusesAnotherIssuer
        , refusesARefusal
        , refusesNothing
        ]
    ]

url :: Text
url =
  fromRight "" $
    authorizationUrl registration endpoints verifier (StateValue "xyz")

commitsToTheProofKey :: TestTree
commitsToTheProofKey =
  testCase "the challenge is committed to" $
    assertBool "no challenge" $
      T.isInfixOf "code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" url
        && T.isInfixOf "code_challenge_method=S256" url

namesTheClient :: TestTree
namesTheClient =
  testCase "the client is named" $
    assertBool "no client" (T.isInfixOf "client_id=web" url)

carriesTheState :: TestTree
carriesTheState =
  testCase "the state is carried" $
    assertBool "no state" (T.isInfixOf "state=xyz" url)

carriesTheScope :: TestTree
carriesTheScope =
  testCase "the scope is carried" $
    assertBool "no scope" (T.isInfixOf "scope=read" url)

carriesTheSecretInTheHeader :: TestTree
carriesTheSecretInTheHeader =
  testCase "the header carries the credentials" $
    credentialsHeader registration @?= Just "Basic d2ViOnMzY3JldA=="

carriesTheSecretInTheBody :: TestTree
carriesTheSecretInTheBody =
  testCase "the body carries the credentials" $
    bodyCredentials registration{registeredStyle = InBody}
      @?= [("client_id", "web"), ("client_secret", "s3cret")]

carriesNothingWhenPublic :: TestTree
carriesNothingWhenPublic =
  testCase "a public client carries only its name" $
    bodyCredentials registration{registeredStyle = NoCredentials}
      @?= [("client_id", "web")]

acceptsWhatIsOurs :: TestTree
acceptsWhatIsOurs =
  testCase "an answer that is ours is accepted" $
    fmap reveal (acceptReturn endpoints (StateValue "xyz") returned)
      @?= Right "the-code"

refusesAnotherState :: TestTree
refusesAnotherState =
  testCase "an answer with another state is refused" $
    isLeft (acceptReturn endpoints (StateValue "other") returned) @?= True

refusesAnotherIssuer :: TestTree
refusesAnotherIssuer =
  testCase "an answer from another server is refused" $
    isLeft (acceptReturn endpoints (StateValue "xyz") elsewhere) @?= True
 where
  elsewhere =
    [(k, if k == "iss" then "https://attacker.example" else v) | (k, v) <- returned]

refusesARefusal :: TestTree
refusesARefusal =
  testCase "an answer carrying a refusal is refused" $
    isLeft
      ( acceptReturn
          endpoints
          (StateValue "xyz")
          (("error", "access_denied") : returned)
      )
      @?= True

refusesNothing :: TestTree
refusesNothing =
  testCase "an answer with no code is refused" $
    isLeft (acceptReturn endpoints (StateValue "xyz") [("state", "xyz")]) @?= True

isLeft :: Either a b -> Bool
isLeft = either (const True) (const False)

endpointTests :: TestTree
endpointTests =
  testGroup
    "endpoints"
    [ assumesThePlainShape
    , takesWhatIsDescribed
    , namesTheIssuerDescribed
    , offersNothingUndescribed
    ]

described :: Metadata
described =
  Metadata
    { metadataIssuer = "https://issuer.example"
    , metadataAuthorizationEndpoint = "https://issuer.example/a"
    , metadataTokenEndpoint = "https://issuer.example/t"
    , metadataIntrospectionEndpoint = "https://issuer.example/i"
    , metadataRevocationEndpoint = "https://issuer.example/r"
    , metadataDeviceEndpoint = "https://issuer.example/d"
    , metadataKeysUri = "https://issuer.example/k"
    , metadataRegistrationEndpoint = "https://issuer.example/g"
    , metadataPushedEndpoint = "https://issuer.example/p"
    , metadataResponseTypes = ["code"]
    , metadataGrantTypes = ["authorization_code"]
    , metadataAuthMethods = ["client_secret_basic"]
    , metadataChallengeMethods = ["S256"]
    , metadataScopes = []
    , metadataIssuerParameter = True
    }

assumesThePlainShape :: TestTree
assumesThePlainShape =
  testCase "an undescribed server is assumed plain" $
    endpointToken (endpointsUnder "https://issuer.example")
      @?= "https://issuer.example/token"

takesWhatIsDescribed :: TestTree
takesWhatIsDescribed =
  testCase "a described server is taken at its word" $
    ( endpointToken (endpointsOf described)
    , endpointAuthorization (endpointsOf described)
    , endpointDevice (endpointsOf described)
    )
      @?= ( "https://issuer.example/t"
          , "https://issuer.example/a"
          , Just "https://issuer.example/d"
          )

namesTheIssuerDescribed :: TestTree
namesTheIssuerDescribed =
  testCase "the issuer described is the one kept" $
    endpointIssuer (endpointsOf described) @?= Issuer "https://issuer.example"

offersNothingUndescribed :: TestTree
offersNothingUndescribed =
  testCase "a plain server offers nothing extra" $
    ( endpointIntrospection (endpointsUnder "https://issuer.example")
    , endpointKeys (endpointsUnder "https://issuer.example")
    )
      @?= (Nothing, Nothing)
