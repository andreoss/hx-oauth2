module Hx.OAuth2.Server.AssertionTest (tests) where

import Data.Aeson (Value, object, (.=))
import Data.Either (fromRight)
import Data.Text (Text)
import Hx.OAuth2.Core.Client (
  AuthMethod (..),
  Client (..),
  clientIdentifier,
 )
import Hx.OAuth2.Core.Error (ErrorCode (..), OAuthError (..))
import Hx.OAuth2.Core.Time (Instant (..))
import Hx.OAuth2.Core.Types (ClientId (..), ClientSecret (..))
import Hx.OAuth2.Jose.Keys (SigningKey, publishedKey)
import Hx.OAuth2.Jose.Sign (
  generateSigningKey,
  signCompact,
  signWithSecret,
 )
import Hx.OAuth2.Server.ClientAuth
import Hx.OAuth2.Server.Dpop (newReplayCache)
import Hx.OAuth2.Server.Fake (runFake)
import Hx.OAuth2.Server.Fixture (confidential, testIssuer)
import Hx.OAuth2.Store.Memory (newClientStore)
import Jose.Jwa (JwsAlg (..))
import Test.Tasty (TestTree, testGroup, withResource)
import Test.Tasty.HUnit (testCase, (@?=))

assertionClaims :: Text -> Int -> Value
assertionClaims identifier expiry =
  object
    [ "iss" .= ("web" :: Text)
    , "sub" .= ("web" :: Text)
    , "aud" .= ("https://issuer.example" :: Text)
    , "exp" .= expiry
    , "jti" .= identifier
    ]

holder :: SigningKey -> Client
holder key =
  confidential
    { clientAuthMethod = PrivateKeyJwt
    , clientSecretHash = Nothing
    , clientKeys = [publishedKey key]
    }

sharing :: Client
sharing =
  confidential
    { clientAuthMethod = ClientSecretJwt
    , clientSecretHash = Nothing
    , clientSharedSecret = Just (ClientSecret "shared")
    }

outcome :: Client -> Text -> IO (Either OAuthError ClientId)
outcome client assertion = do
  store <- newClientStore [client]
  cache <- newReplayCache 300
  runFake (Instant 1000) $
    fmap clientIdentifier
      <$> authenticate
        store
        cache
        testIssuer
        (PresentedAssertion (ClientId "web") assertion)

signedBy :: SigningKey -> Text -> Int -> Text
signedBy key identifier expiry =
  fromRight "" (signCompact key "JWT" (assertionClaims identifier expiry))

tests :: TestTree
tests =
  withResource (generateSigningKey 256 "client" RS256) (const (pure ())) $ \key ->
    testGroup
      "assertion"
      [ acceptsASignedAssertion key
      , refusesAReplayedAssertion key
      , refusesAnExpiredAssertion key
      , refusesAnotherAudience key
      , refusesAnotherKey key
      , acceptsASharedSecretAssertion
      , refusesAnotherSharedSecret
      ]

acceptsASignedAssertion :: IO SigningKey -> TestTree
acceptsASignedAssertion held = testCase "an assertion the client signed is accepted" $ do
  key <- held
  r <- outcome (holder key) (signedBy key "one" 2000)
  r @?= Right (ClientId "web")

refusesAReplayedAssertion :: IO SigningKey -> TestTree
refusesAReplayedAssertion held = testCase "an assertion is accepted once" $ do
  key <- held
  store <- newClientStore [holder key]
  cache <- newReplayCache 300
  r <- runFake (Instant 1000) $ do
    let presented = PresentedAssertion (ClientId "web") (signedBy key "two" 2000)
    _ <- authenticate store cache testIssuer presented
    authenticate store cache testIssuer presented
  fmap errorCode (asError r) @?= Just InvalidClient

refusesAnExpiredAssertion :: IO SigningKey -> TestTree
refusesAnExpiredAssertion held = testCase "an assertion past its deadline is refused" $ do
  key <- held
  r <- outcome (holder key) (signedBy key "three" 500)
  fmap errorCode (asError r) @?= Just InvalidClient

refusesAnotherAudience :: IO SigningKey -> TestTree
refusesAnotherAudience held = testCase "an assertion for another server is refused" $ do
  key <- held
  let claims =
        object
          [ "iss" .= ("web" :: Text)
          , "sub" .= ("web" :: Text)
          , "aud" .= ("https://elsewhere.example" :: Text)
          , "exp" .= (2000 :: Int)
          , "jti" .= ("four" :: Text)
          ]
  r <- outcome (holder key) (fromRight "" (signCompact key "JWT" claims))
  fmap errorCode (asError r) @?= Just InvalidClient

refusesAnotherKey :: IO SigningKey -> TestTree
refusesAnotherKey held = testCase "an assertion signed elsewhere is refused" $ do
  key <- held
  other <- generateSigningKey 256 "other" RS256
  r <- outcome (holder key) (signedBy other "five" 2000)
  fmap errorCode (asError r) @?= Just InvalidClient

acceptsASharedSecretAssertion :: TestTree
acceptsASharedSecretAssertion = testCase "a shared secret assertion is accepted" $ do
  r <-
    outcome
      sharing
      (fromRight "" (signWithSecret "shared" (assertionClaims "six" 2000)))
  r @?= Right (ClientId "web")

refusesAnotherSharedSecret :: TestTree
refusesAnotherSharedSecret = testCase "another shared secret is refused" $ do
  r <-
    outcome
      sharing
      (fromRight "" (signWithSecret "other" (assertionClaims "seven" 2000)))
  fmap errorCode (asError r) @?= Just InvalidClient

asError :: Either OAuthError a -> Maybe OAuthError
asError = either Just (const Nothing)
