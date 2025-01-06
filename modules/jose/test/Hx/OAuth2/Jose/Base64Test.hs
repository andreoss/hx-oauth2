module Hx.OAuth2.Jose.Base64Test (tests) where

import Data.ByteString qualified as BS
import Data.Text qualified as T
import Hx.OAuth2.Jose.Base64
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase, (@?=))
import Test.Tasty.QuickCheck (testProperty, (===))

tests :: TestTree
tests =
  testGroup
    "base64url"
    [ roundTrips
    , hasNoPadding
    , refusesPadding
    , refusesStandardAlphabet
    , refusesTruncated
    , acceptsKnownValue
    ]

roundTrips :: TestTree
roundTrips = testProperty "decoding undoes encoding" $ \ws ->
  let b = BS.pack ws
   in decodeBase64Url (encodeBase64Url b) === Right b

hasNoPadding :: TestTree
hasNoPadding =
  testProperty "nothing is padded" $
    not . T.any (== '=') . encodeBase64Url . BS.pack

refusesPadding :: TestTree
refusesPadding =
  testCase "a padded value is refused" $
    isBase64Url "YQ==" @?= False

refusesStandardAlphabet :: TestTree
refusesStandardAlphabet =
  testCase "the standard alphabet is refused" $
    isBase64Url "a+b/c" @?= False

refusesTruncated :: TestTree
refusesTruncated =
  testCase "a value that cannot decode is refused" $
    isBase64Url "a" @?= False

acceptsKnownValue :: TestTree
acceptsKnownValue =
  testCase "a known value encodes as published" $
    encodeBase64Url (BS.pack [3, 236, 255, 224, 193]) @?= "A-z_4ME"
