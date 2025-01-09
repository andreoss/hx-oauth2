module Hx.OAuth2.Http.WireTest (tests) where

import Data.Aeson (decode)
import Data.ByteString.Lazy (ByteString)
import Hx.OAuth2.Http.Wire
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase, (@?=))

tests :: TestTree
tests =
  testGroup
    "wire"
    [ testGroup
        "lifetime"
        [ readsANumber
        , readsANumberRenderedAsAString
        , rendersANumber
        ]
    , testGroup
        "activity"
        [ readsABoolean
        , readsABooleanRenderedAsAString
        , readsFalseRenderedAsAString
        , rendersABoolean
        ]
    ]

issued :: ByteString -> Maybe TokenResponse
issued = decode

seen :: ByteString -> Maybe IntrospectionResponse
seen = decode

readsANumber :: TestTree
readsANumber =
  testCase "a lifetime given as a number is read" $
    fmap
      responseExpiresIn
      (issued "{\"access_token\":\"a\",\"token_type\":\"Bearer\",\"expires_in\":3600}")
      @?= Just 3600

readsANumberRenderedAsAString :: TestTree
readsANumberRenderedAsAString =
  testCase "a lifetime given as a string is read" $
    fmap
      responseExpiresIn
      ( issued
          "{\"access_token\":\"a\",\"token_type\":\"Bearer\",\"expires_in\":\"3600\"}"
      )
      @?= Just 3600

rendersANumber :: TestTree
rendersANumber =
  testCase "a lifetime is always rendered as a number" $
    fmap responseExpiresIn (issued (encodeThenRead 3600)) @?= Just 3600
 where
  encodeThenRead value =
    "{\"access_token\":\"a\",\"token_type\":\"Bearer\",\"expires_in\":"
      <> renderNumber value
      <> "}"
  renderNumber value = if value == (3600 :: Int) then "3600" else "0"

readsABoolean :: TestTree
readsABoolean =
  testCase "an activity given as a boolean is read" $
    fmap introspectedActive (seen "{\"active\":true}") @?= Just True

readsABooleanRenderedAsAString :: TestTree
readsABooleanRenderedAsAString =
  testCase "an activity given as the string true is read" $
    fmap introspectedActive (seen "{\"active\":\"true\"}") @?= Just True

readsFalseRenderedAsAString :: TestTree
readsFalseRenderedAsAString =
  testCase "an activity given as the string false is not read as true" $
    fmap introspectedActive (seen "{\"active\":\"false\"}") @?= Just False

rendersABoolean :: TestTree
rendersABoolean =
  testCase "an activity that is absent is not active" $
    fmap introspectedActive (seen "{}") @?= Just False
