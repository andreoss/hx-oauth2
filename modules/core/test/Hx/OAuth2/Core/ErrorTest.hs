module Hx.OAuth2.Core.ErrorTest (tests) where

import Data.List (nub)
import Hx.OAuth2.Core.Error
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, testCase, (@?=))

codes :: [ErrorCode]
codes = [minBound .. maxBound]

tests :: TestTree
tests =
  testGroup
    "error"
    [ namesAreDistinct
    , namesRoundTrip
    , statusesAreKnown
    , clientFailureIsUnauthorized
    , descriptionIsCarried
    ]

namesAreDistinct :: TestTree
namesAreDistinct =
  testCase "no two codes share a name" $
    length (nub (map errorCodeText codes)) @?= length codes

namesRoundTrip :: TestTree
namesRoundTrip =
  testCase "a name maps back to its code" $
    map (errorCodeFromText . errorCodeText) codes @?= map Just codes

statusesAreKnown :: TestTree
statusesAreKnown =
  testCase "every status is one we answer with" $
    assertBool "unexpected status" $
      all ((`elem` [400, 401, 403, 500, 503]) . errorStatus) codes

clientFailureIsUnauthorized :: TestTree
clientFailureIsUnauthorized =
  testCase "client failure answers 401" $
    errorStatus InvalidClient @?= 401

descriptionIsCarried :: TestTree
descriptionIsCarried =
  testCase "a description reaches the error" $
    errorDescription (describe "bad" (oauthError InvalidRequest)) @?= Just "bad"
