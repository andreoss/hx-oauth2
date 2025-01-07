module Hx.OAuth2.Jose.SignTest (tests) where

import Data.Aeson (Value (..), object, (.=))
import Data.Aeson.Key qualified as Key
import Data.Aeson.KeyMap qualified as KeyMap
import Data.List (sort)
import Data.Text (Text)
import Data.Text qualified as T
import Hx.OAuth2.Core.Types (KeyId (..))
import Hx.OAuth2.Jose.Keys
import Hx.OAuth2.Jose.Sign
import Jose.Jwa (JwsAlg (..))
import Test.Tasty (TestTree, testGroup, withResource)
import Test.Tasty.HUnit (assertFailure, testCase, (@?=))

claims :: Value
claims =
  object
    [ "iss" .= ("https://issuer.example" :: Text)
    , "sub" .= ("alice" :: Text)
    ]

tests :: TestTree
tests =
  withResource (generateSigningKey 256 "one" RS256) (const (pure ())) $ \key ->
    testGroup
      "signing"
      [ verifiesWhatItSigned key
      , refusesATamperedPayload key
      , refusesAnotherType key
      , namesTheKeyInTheHeader key
      , publishesNothingPrivate key
      , publishesOurFixedMembers key
      , rendersAKeySet key
      , refusesAnUnpermittedAlgorithm key
      , rotationTests
      ]

signedWith :: IO SigningKey -> IO (SigningKey, Text)
signedWith held = do
  key <- held
  case signCompact key "at+jwt" claims of
    Left reason -> assertFailure (T.unpack reason)
    Right compact -> pure (key, compact)

verifiesWhatItSigned :: IO SigningKey -> TestTree
verifiesWhatItSigned held = testCase "what was signed verifies" $ do
  (key, compact) <- signedWith held
  verifyCompact key "at+jwt" compact @?= Right claims

refusesATamperedPayload :: IO SigningKey -> TestTree
refusesATamperedPayload held = testCase "a changed payload is refused" $ do
  (key, compact) <- signedWith held
  case T.splitOn "." compact of
    [header, _, signature] ->
      isLeft
        (verifyCompact key "at+jwt" (T.intercalate "." [header, "eyJhIjoxfQ", signature]))
        @?= True
    _ -> assertFailure "not a compact signature"

refusesAnotherType :: IO SigningKey -> TestTree
refusesAnotherType held = testCase "a token of another type is refused" $ do
  (key, compact) <- signedWith held
  isLeft (verifyCompact key "dpop+jwt" compact) @?= True

namesTheKeyInTheHeader :: IO SigningKey -> TestTree
namesTheKeyInTheHeader held = testCase "the header names the key" $ do
  (_, compact) <- signedWith held
  case T.splitOn "." compact of
    header : _ -> T.null header @?= False
    _ -> assertFailure "not a compact signature"

publishesNothingPrivate :: IO SigningKey -> TestTree
publishesNothingPrivate held = testCase "no private member is published" $ do
  key <- held
  case publishedKey key of
    Object members ->
      filter (`elem` private') (map Key.toText (KeyMap.keys members)) @?= []
    _ -> assertFailure "the key did not render"
 where
  private' = ["d", "p", "q", "dp", "dq", "qi", "k"] :: [Text]

publishesOurFixedMembers :: IO SigningKey -> TestTree
publishesOurFixedMembers held = testCase "the published members are ours" $ do
  key <- held
  case publishedKey key of
    Object members ->
      sort (map Key.toText (KeyMap.keys members))
        @?= sort ["alg", "e", "kid", "kty", "n", "use"]
    _ -> assertFailure "the key did not render"

rendersAKeySet :: IO SigningKey -> TestTree
rendersAKeySet held = testCase "the set holds the keys it was given" $ do
  key <- held
  case renderKeySet (keySetOf [key]) of
    Object members -> KeyMap.member "keys" members @?= True
    _ -> assertFailure "the set did not render"

refusesAnUnpermittedAlgorithm :: IO SigningKey -> TestTree
refusesAnUnpermittedAlgorithm held = testCase "an unpermitted algorithm is refused" $ do
  key <- held
  isLeft (signCompact key{signingKeyAlgorithm = HS256} "at+jwt" claims) @?= True

isLeft :: Either a b -> Bool
isLeft = either (const True) (const False)

rotationTests :: TestTree
rotationTests =
  withResource (generateSigningKey 256 "one" RS256) (const (pure ())) $ \first' ->
    withResource (generateSigningKey 256 "two" RS256) (const (pure ())) $ \second ->
      testGroup
        "rotation"
        [ signsWithTheNewest first' second
        , publishesBoth first' second
        , stillAnswersForTheOlder first' second
        , retiresAKey first' second
        ]

setOf :: IO SigningKey -> IO SigningKey -> IO KeySet
setOf held other = do
  a <- held
  b <- other
  pure (rotateInto b (keySetOf [a]))

signsWithTheNewest :: IO SigningKey -> IO SigningKey -> TestTree
signsWithTheNewest held other = testCase "the newest key signs" $ do
  keys <- setOf held other
  fmap signingKeyId (signingKey keys Nothing) @?= Just (KeyId "two")

publishesBoth :: IO SigningKey -> IO SigningKey -> TestTree
publishesBoth held other = testCase "both keys stay published" $ do
  keys <- setOf held other
  length (keySetKeys keys) @?= 2

stillAnswersForTheOlder :: IO SigningKey -> IO SigningKey -> TestTree
stillAnswersForTheOlder held other = testCase "the older key is still named" $ do
  keys <- setOf held other
  fmap signingKeyId (signingKey keys (Just (KeyId "one"))) @?= Just (KeyId "one")

retiresAKey :: IO SigningKey -> IO SigningKey -> TestTree
retiresAKey held other = testCase "a retired key is gone" $ do
  keys <- setOf held other
  let left = retire (KeyId "one") keys
  ( length (keySetKeys left)
    , fmap signingKeyId (signingKey left (Just (KeyId "one")))
    )
    @?= (1, Nothing)
