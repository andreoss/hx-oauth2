module Hx.OAuth2.Client.ResourceTest (tests) where

import Control.Monad (void)
import Data.Aeson (Value (..), decodeStrict)
import Data.Aeson.Key qualified as Key
import Data.Aeson.KeyMap qualified as KeyMap
import Data.Either (fromRight)
import Data.Text (Text)
import Data.Text qualified as T
import Hx.OAuth2.Client.Proof (proofFor)
import Hx.OAuth2.Client.Resource
import Hx.OAuth2.Core.Scope qualified as Scope
import Hx.OAuth2.Core.Time (Instant (..))
import Hx.OAuth2.Core.Types (Jti (..))
import Hx.OAuth2.Jose.Base64 (decodeBase64Url)
import Hx.OAuth2.Jose.Keys (SigningKey, publishedKey)
import Hx.OAuth2.Jose.Sign (generateSigningKey, verifyWithKey)
import Jose.Jwa (JwsAlg (..))
import Test.Tasty (TestTree, testGroup, withResource)
import Test.Tasty.HUnit (assertBool, testCase, (@?=))

tests :: TestTree
tests =
  testGroup
    "resource guard"
    [ testGroup
        "bearer"
        [ takesTheCredential
        , takesItWhateverTheCase
        , takesNothingElse
        , takesNothingWhenAbsent
        ]
    , proofTests
    , stepUpTests
    , testGroup
        "challenge"
        [ namesTheRealm
        , namesTheFault
        , namesTheScopeWanted
        , saysLittleWhenNoneWasOffered
        ]
    ]

headers :: Text -> [(Text, Text)]
headers value = [("Authorization", value)]

takesTheCredential :: TestTree
takesTheCredential =
  testCase "a bearer credential is taken" $
    bearerOf (headers "Bearer abc") @?= Just "abc"

takesItWhateverTheCase :: TestTree
takesItWhateverTheCase =
  testCase "the scheme is read whatever its case" $
    bearerOf [("authorization", "bearer abc")] @?= Just "abc"

takesNothingElse :: TestTree
takesNothingElse =
  testCase "another scheme is not taken" $
    bearerOf (headers "Basic abc") @?= Nothing

takesNothingWhenAbsent :: TestTree
takesNothingWhenAbsent =
  testCase "nothing is taken when nothing is sent" $
    bearerOf [] @?= Nothing

namesTheRealm :: TestTree
namesTheRealm =
  testCase "the challenge names a realm" $
    assertBool "no realm" $
      T.isInfixOf
        "Bearer realm="
        (renderChallenge (Challenge Nothing "x" Scope.empty))

namesTheFault :: TestTree
namesTheFault =
  testCase "the challenge names the fault" $
    assertBool "no fault" $
      T.isInfixOf "error=\"invalid_token\"" rendered
        && T.isInfixOf "error_description=\"it is not active\"" rendered
 where
  rendered =
    renderChallenge
      (Challenge (Just "invalid_token") "it is not active" Scope.empty)

namesTheScopeWanted :: TestTree
namesTheScopeWanted =
  testCase "the challenge names what was wanted" $
    assertBool "no scope" (T.isInfixOf "scope=\"read write\"" rendered)
 where
  rendered =
    renderChallenge
      ( Challenge
          (Just "insufficient_scope")
          "more is needed"
          (Scope.fromList ["read", "write"])
      )

saysLittleWhenNoneWasOffered :: TestTree
saysLittleWhenNoneWasOffered =
  testCase "no fault is named when none is known" $
    renderChallenge (Challenge Nothing "a credential is needed" Scope.empty)
      @?= "Bearer realm=\"resource\""

proofTests :: TestTree
proofTests =
  withResource (generateSigningKey 256 "client" RS256) (const (pure ())) $ \key ->
    testGroup
      "proof"
      [ namesTheKeyItWasMadeWith key
      , namesTheCall key
      , carriesANonceWhenAsked key
      , verifiesUnderItsOwnKey key
      ]

made :: IO SigningKey -> Maybe Text -> IO Text
made held nonce = do
  key <- held
  pure $
    fromRight
      ""
      ( proofFor
          key
          "POST"
          "https://issuer.example/token"
          nonce
          (Jti "one")
          (Instant 1000)
      )

claimsOfProof :: Text -> Maybe Value
claimsOfProof compact = case T.splitOn "." compact of
  [_, payload, _] -> do
    raw <- either (const Nothing) Just (decodeBase64Url payload)
    decodeStrict raw
  _ -> Nothing

headerOfProof :: Text -> Maybe Value
headerOfProof compact = case T.splitOn "." compact of
  rendered : _ -> do
    raw <- either (const Nothing) Just (decodeBase64Url rendered)
    decodeStrict raw
  _ -> Nothing

memberOf :: Text -> Value -> Maybe Value
memberOf name (Object members) = KeyMap.lookup (Key.fromText name) members
memberOf _ _ = Nothing

namesTheKeyItWasMadeWith :: IO SigningKey -> TestTree
namesTheKeyItWasMadeWith held = testCase "the header carries the key" $ do
  compact <- made held Nothing
  fmap (void . memberOf "jwk") (headerOfProof compact)
    @?= Just (Just ())

namesTheCall :: IO SigningKey -> TestTree
namesTheCall held = testCase "the proof names the call it is for" $ do
  compact <- made held Nothing
  fmap (\c -> (memberOf "htm" c, memberOf "htu" c)) (claimsOfProof compact)
    @?= Just
      ( Just (String "POST")
      , Just (String "https://issuer.example/token")
      )

carriesANonceWhenAsked :: IO SigningKey -> TestTree
carriesANonceWhenAsked held = testCase "a nonce is carried when one is given" $ do
  compact <- made held (Just "from-the-server")
  fmap (memberOf "nonce") (claimsOfProof compact)
    @?= Just (Just (String "from-the-server"))

verifiesUnderItsOwnKey :: IO SigningKey -> TestTree
verifiesUnderItsOwnKey held = testCase "the proof verifies under its own key" $ do
  key <- held
  compact <- made held Nothing
  fmap
    (void . memberOf "jti")
    (asRight (verifyWithKey (publishedKey key) (Just "dpop+jwt") compact))
    @?= Just (Just ())
 where
  asRight = either (const Nothing) Just

stepUpTests :: TestTree
stepUpTests =
  testGroup
    "step up"
    [ namesTheFaultItRaises
    , namesWhatIsWanted
    , namesHowRecent
    , saysSomethingWithNeither
    ]

namesTheFaultItRaises :: TestTree
namesTheFaultItRaises =
  testCase "the fault names insufficient authentication" $
    challengeError (stepUp [] Nothing) @?= Just "insufficient_user_authentication"

namesWhatIsWanted :: TestTree
namesWhatIsWanted =
  testCase "the values wanted are named" $
    assertBool "not named" $
      T.isInfixOf "strong" (challengeDescription (stepUp ["strong"] Nothing))

namesHowRecent :: TestTree
namesHowRecent =
  testCase "how recent it must be is named" $
    assertBool "not named" $
      T.isInfixOf "60 seconds" (challengeDescription (stepUp ["strong"] (Just 60)))

saysSomethingWithNeither :: TestTree
saysSomethingWithNeither =
  testCase "something is said with neither given" $
    assertBool "said nothing" $
      not (T.null (challengeDescription (stepUp [] Nothing)))
