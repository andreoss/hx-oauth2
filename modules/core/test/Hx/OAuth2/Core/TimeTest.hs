module Hx.OAuth2.Core.TimeTest (tests) where

import Hx.OAuth2.Core.Time
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, testCase, (@?=))

tests :: TestTree
tests =
  testGroup
    "time"
    [ deadlineIsTheSum
    , liveBeforeDeadline
    , liveAtDeadline
    , deadAfterDeadline
    , skewAccepts
    , skewRefuses
    , defaultsAreShortLived
    ]

deadlineIsTheSum :: TestTree
deadlineIsTheSum =
  testCase "a deadline is the instant plus the span" $
    expiresAt (Instant 1000) (Seconds 60) @?= Instant 1060

liveBeforeDeadline :: TestTree
liveBeforeDeadline =
  testCase "before the deadline nothing has expired" $
    hasExpired (Instant 1060) (Instant 1059) @?= False

liveAtDeadline :: TestTree
liveAtDeadline =
  testCase "the deadline itself is still usable" $
    hasExpired (Instant 1060) (Instant 1060) @?= False

deadAfterDeadline :: TestTree
deadAfterDeadline =
  testCase "past the deadline it has expired" $
    hasExpired (Instant 1060) (Instant 1061) @?= True

skewAccepts :: TestTree
skewAccepts =
  testCase "a claim inside the skew is tolerated" $
    assertBool "refused" (withinSkew (Seconds 60) (Instant 1030) (Instant 1000))

skewRefuses :: TestTree
skewRefuses =
  testCase "a claim outside the skew is refused" $
    assertBool "tolerated" . not $
      withinSkew (Seconds 60) (Instant 1061) (Instant 1000)

defaultsAreShortLived :: TestTree
defaultsAreShortLived =
  testCase "a code outlives nothing else" $
    assertBool "code is long lived" $
      authorizationCodeTtl defaultLifetimes <= Seconds 60
        && accessTokenTtl defaultLifetimes <= Seconds 3600
