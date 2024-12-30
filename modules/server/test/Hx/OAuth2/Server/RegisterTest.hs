module Hx.OAuth2.Server.RegisterTest (tests) where

import Control.Monad (void)
import Data.Aeson (object, (.=))
import Data.Either (fromRight, isRight)
import Data.Text (Text)
import Hx.OAuth2.Core.Client (Client (..))
import Hx.OAuth2.Core.Error (ErrorCode (..), OAuthError (..))
import qualified Hx.OAuth2.Core.Scope as Scope
import Hx.OAuth2.Core.Time (Instant (..))
import Hx.OAuth2.Core.Types (ClientId (..))
import Hx.OAuth2.Core.Request (RegistrationRequest (..))
import Hx.OAuth2.Jose.Keys (publishedKey)
import Hx.OAuth2.Jose.Sign (generateSigningKey, signCompact)
import Hx.OAuth2.Server.ClientAuth (Presented (..), authenticate)
import Hx.OAuth2.Server.Dpop (newReplayCache)
import Hx.OAuth2.Server.Fake (Fake, runFake)
import Hx.OAuth2.Server.Fixture (testIssuer)
import Hx.OAuth2.Server.Register
import Hx.OAuth2.Store.Memory (newClientStore)
import Hx.OAuth2.Store.Ports (ClientStore, findClient)
import Jose.Jwa (JwsAlg (..))
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase, (@?=))

asking :: RegistrationRequest
asking =
  RegistrationRequest
    { registeringRedirects = ["https://new.example/cb"]
    , registeringGrants = ["authorization_code"]
    , registeringScope = Scope.fromList ["read"]
    , registeringMethod = Nothing
    , registeringName = Nothing
    , registeringKeys = []
    }

registering
  :: RegistrationRequest
  -> (Either OAuthError Registered -> ClientStore Fake -> Fake a)
  -> IO a
registering request rest = do
  store <- newClientStore []
  runFake (Instant 1000) $ do
    outcome <- register store request
    rest outcome store

tests :: TestTree
tests =
  testGroup
    "registration"
    [ acceptsAGoodDocument
    , namesTheClientItMade
    , holdsTheClientItMade
    , refusesAnUnusableEndpoint
    , refusesAnUnknownGrant
    , refusesAnUnknownMethod
    , requiresAnEndpointForTheCodeGrant
    , refusesAKeyMethodWithoutKeys
    , holdsAKeyClientsKeys
    , holdsASharedSecretClientsSecret
    , acceptsAnAssertionFromARegisteredKey
    , withholdsASecretFromAPublicClient
    , readsBackWithItsToken
    , refusesAnotherToken
    , withdrawsWithItsToken
    ]

acceptsAGoodDocument :: TestTree
acceptsAGoodDocument = testCase "a usable document is accepted" $ do
  r <- registering asking (\outcome _ -> pure (fmap (const ()) outcome))
  r @?= Right ()

namesTheClientItMade :: TestTree
namesTheClientItMade = testCase "the registration names a client" $ do
  r <- registering asking (\outcome _ -> pure (fmap registeredIdentifier outcome))
  fmap (/= ClientId "") r @?= Right True

holdsTheClientItMade :: TestTree
holdsTheClientItMade = testCase "the client is held afterwards" $ do
  r <- registering asking $ \outcome store -> case outcome of
    Left _ -> pure Nothing
    Right made ->
      fmap (fmap clientIdentifier) (findClient store (registeredIdentifier made))
  fmap (/= ClientId "") r @?= Just True

refusesAnUnusableEndpoint :: TestTree
refusesAnUnusableEndpoint = testCase "an unusable endpoint is refused" $ do
  r <-
    registering
      asking{registeringRedirects = ["http://new.example/cb"]}
      (\outcome _ -> pure (fmap errorCode (asError outcome)))
  r @?= Just InvalidRedirectUri

refusesAnUnknownGrant :: TestTree
refusesAnUnknownGrant = testCase "an unknown grant is refused" $ do
  r <-
    registering
      asking{registeringGrants = ["magic"]}
      (\outcome _ -> pure (fmap errorCode (asError outcome)))
  r @?= Just InvalidClientMetadata

refusesAnUnknownMethod :: TestTree
refusesAnUnknownMethod = testCase "an unknown method is refused" $ do
  r <-
    registering
      asking{registeringMethod = Just "magic"}
      (\outcome _ -> pure (fmap errorCode (asError outcome)))
  r @?= Just InvalidClientMetadata

requiresAnEndpointForTheCodeGrant :: TestTree
requiresAnEndpointForTheCodeGrant =
  testCase "the code grant needs somewhere to answer" $ do
    r <-
      registering
        asking{registeringRedirects = []}
        (\outcome _ -> pure (fmap errorCode (asError outcome)))
    r @?= Just InvalidRedirectUri

refusesAKeyMethodWithoutKeys :: TestTree
refusesAKeyMethodWithoutKeys =
  testCase "a key method without a key set is refused" $ do
    r <-
      registering
        asking{registeringMethod = Just "private_key_jwt"}
        (\outcome _ -> pure (fmap errorCode (asError outcome)))
    r @?= Just InvalidClientMetadata

holdsAKeyClientsKeys :: TestTree
holdsAKeyClientsKeys = testCase "a key client keeps the keys it registered" $ do
  let key = object ["kty" .= ("RSA" :: String), "n" .= ("abc" :: String)]
  r <-
    registering
      asking
        { registeringMethod = Just "private_key_jwt"
        , registeringKeys = [key]
        }
      ( \outcome _ -> pure $ case outcome of
          Left _ -> Nothing
          Right made ->
            Just
              ( clientKeys (registeredClient' made)
              , void (registeredCredential made)
              )
      )
  r @?= Just ([key], Nothing)

holdsASharedSecretClientsSecret :: TestTree
holdsASharedSecretClientsSecret =
  testCase "a shared secret client keeps a secret to sign with" $ do
    r <-
      registering
        asking{registeringMethod = Just "client_secret_jwt"}
        ( \outcome _ -> pure $ case outcome of
            Left _ -> Nothing
            Right made ->
              Just
                ( void (clientSharedSecret (registeredClient' made))
                , void (registeredCredential made)
                )
        )
    r @?= Just (Just (), Just ())

acceptsAnAssertionFromARegisteredKey :: TestTree
acceptsAnAssertionFromARegisteredKey =
  testCase "a client authenticates with the key it registered" $ do
    key <- generateSigningKey 256 "client" RS256
    store <- newClientStore []
    cache <- newReplayCache 300
    r <- runFake (Instant 1000) $ do
      outcome <-
        register
          store
          asking
            { registeringMethod = Just "private_key_jwt"
            , registeringKeys = [publishedKey key]
            }
      case outcome of
        Left reason -> pure (Left reason)
        Right made -> do
          let named = case registeredIdentifier made of ClientId t -> t
              claims =
                object
                  [ "iss" .= named
                  , "sub" .= named
                  , "aud" .= ("https://issuer.example" :: Text)
                  , "exp" .= (2000 :: Int)
                  , "jti" .= ("one" :: Text)
                  ]
              assertion = fromRight "" (signCompact key "JWT" claims)
          authenticate
            store
            cache
            testIssuer
            (PresentedAssertion (registeredIdentifier made) assertion)
    isRight r @?= True

withholdsASecretFromAPublicClient :: TestTree
withholdsASecretFromAPublicClient =
  testCase "a public client is given no credential" $ do
    r <-
      registering
        asking{registeringMethod = Just "none"}
        (\outcome _ -> pure (fmap (fmap (const ()) . registeredCredential) outcome))
    r @?= Right Nothing

readsBackWithItsToken :: TestTree
readsBackWithItsToken = testCase "the registration reads back with its token" $ do
  r <- registering asking $ \outcome store -> case outcome of
    Left _ -> pure Nothing
    Right made ->
      Just . fmap clientIdentifier
        <$> readRegistration
          store
          (registeredIdentifier made)
          (registeredAccessToken made)
  fmap (fmap (const ())) r @?= Just (Right ())

refusesAnotherToken :: TestTree
refusesAnotherToken = testCase "another token reads nothing" $ do
  r <- registering asking $ \outcome store -> case outcome of
    Left _ -> pure Nothing
    Right made ->
      Just . fmap errorCode . asError
        <$> readRegistration store (registeredIdentifier made) "nothing"
  r @?= Just (Just InvalidToken)

withdrawsWithItsToken :: TestTree
withdrawsWithItsToken = testCase "a withdrawn registration is gone" $ do
  r <- registering asking $ \outcome store -> case outcome of
    Left _ -> pure Nothing
    Right made -> do
      _ <-
        forgetRegistration
          store
          (registeredIdentifier made)
          (registeredAccessToken made)
      Just . fmap (const ()) <$> findClient store (registeredIdentifier made)
  r @?= Just Nothing

asError :: Either OAuthError a -> Maybe OAuthError
asError = either Just (const Nothing)
