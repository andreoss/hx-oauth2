module Hx.OAuth2.Server.DpopTest (tests) where

import Control.Monad (void)
import Data.Aeson (Value, object, (.=))
import Data.Text (Text)
import Data.Text qualified as T
import Hx.OAuth2.Core.Error (ErrorCode (..), OAuthError (..))
import Hx.OAuth2.Core.Time (Instant (..), defaultLifetimes)
import Hx.OAuth2.Jose.Keys (SigningKey, publishedKey)
import Hx.OAuth2.Jose.Sign (generateSigningKey, signCompactWith)
import Hx.OAuth2.Jose.Thumbprint (thumbprintOfValue)
import Hx.OAuth2.Server.Dpop
import Hx.OAuth2.Server.Fake (runFake)
import Jose.Jwa (JwsAlg (..))
import Test.Tasty (TestTree, testGroup, withResource)
import Test.Tasty.HUnit (testCase, (@?=))

target :: Text
target = "https://issuer.example/token"

proofOf :: SigningKey -> Text -> Text -> Text -> Int -> Text
proofOf key method target' identifier issued =
  case signCompactWith key "dpop+jwt" ["jwk" .= publishedKey key] claims of
    Left reason -> T.pack (show reason)
    Right compact -> compact
 where
  claims :: Value
  claims =
    object
      [ "jti" .= identifier
      , "htm" .= method
      , "htu" .= target'
      , "iat" .= issued
      ]

checked :: Text -> IO (Either OAuthError Proof)
checked compact = do
  cache <- newReplayCache 300
  runFake (Instant 1000) (checkProof cache defaultLifetimes "POST" target compact)

tests :: TestTree
tests =
  withResource (generateSigningKey 256 "client" RS256) (const (pure ())) $ \key ->
    testGroup
      "proof of possession"
      [ acceptsAGoodProof key
      , bindsToTheKey key
      , refusesAReplay key
      , refusesAnotherMethod key
      , refusesAnotherTarget key
      , refusesAStaleProof key
      , refusesSomethingElse key
      ]

acceptsAGoodProof :: IO SigningKey -> TestTree
acceptsAGoodProof held = testCase "a timely proof is accepted" $ do
  key <- held
  outcome <- checked (proofOf key "POST" target "one" 1000)
  void outcome @?= Right ()

bindsToTheKey :: IO SigningKey -> TestTree
bindsToTheKey held = testCase "the proof names the key it was made with" $ do
  key <- held
  outcome <- checked (proofOf key "POST" target "two" 1000)
  fmap proofThumbprint (asMaybe outcome)
    @?= either (const Nothing) Just (thumbprintOfValue (publishedKey key))

refusesAReplay :: IO SigningKey -> TestTree
refusesAReplay held = testCase "the same proof is refused twice" $ do
  key <- held
  cache <- newReplayCache 300
  outcome <- runFake (Instant 1000) $ do
    _ <-
      checkProof
        cache
        defaultLifetimes
        "POST"
        target
        (proofOf key "POST" target "three" 1000)
    checkProof
      cache
      defaultLifetimes
      "POST"
      target
      (proofOf key "POST" target "three" 1000)
  fmap errorCode (asError outcome) @?= Just InvalidDpopProof

refusesAnotherMethod :: IO SigningKey -> TestTree
refusesAnotherMethod held = testCase "a proof for another method is refused" $ do
  key <- held
  outcome <- checked (proofOf key "GET" target "four" 1000)
  fmap errorCode (asError outcome) @?= Just InvalidDpopProof

refusesAnotherTarget :: IO SigningKey -> TestTree
refusesAnotherTarget held = testCase "a proof for another target is refused" $ do
  key <- held
  outcome <- checked (proofOf key "POST" "https://elsewhere.example" "five" 1000)
  fmap errorCode (asError outcome) @?= Just InvalidDpopProof

refusesAStaleProof :: IO SigningKey -> TestTree
refusesAStaleProof held = testCase "a proof made long ago is refused" $ do
  key <- held
  outcome <- checked (proofOf key "POST" target "six" 1)
  fmap errorCode (asError outcome) @?= Just InvalidDpopProof

refusesSomethingElse :: IO SigningKey -> TestTree
refusesSomethingElse _ = testCase "something that is not a proof is refused" $ do
  outcome <- checked "not-a-proof"
  fmap errorCode (asError outcome) @?= Just InvalidDpopProof

asMaybe :: Either e a -> Maybe a
asMaybe = either (const Nothing) Just

asError :: Either OAuthError a -> Maybe OAuthError
asError = either Just (const Nothing)
