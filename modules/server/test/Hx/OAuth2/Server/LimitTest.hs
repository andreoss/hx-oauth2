module Hx.OAuth2.Server.LimitTest (tests) where

import Hx.OAuth2.Core.Time (Instant (..), Seconds (..))
import Hx.OAuth2.Server.Limit
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase, (@?=))

tests :: TestTree
tests =
  testGroup
    "limit"
    [ admitsWithinTheWindow
    , refusesBeyondTheWindow
    , namesWhenToReturn
    , startsAgainAfterTheWindow
    , countsEachCallerApart
    , unlimitedAdmitsEverything
    ]

admitsWithinTheWindow :: TestTree
admitsWithinTheWindow = testCase "the first calls are admitted" $ do
  limiter <- newFixedWindow 2 (Seconds 60)
  first <- admit limiter "web" (Instant 1000)
  second <- admit limiter "web" (Instant 1001)
  (first, second) @?= (Allowed, Allowed)

refusesBeyondTheWindow :: TestTree
refusesBeyondTheWindow = testCase "the call beyond the allowance is refused" $ do
  limiter <- newFixedWindow 2 (Seconds 60)
  _ <- admit limiter "web" (Instant 1000)
  _ <- admit limiter "web" (Instant 1001)
  third <- admit limiter "web" (Instant 1002)
  third @?= TooMany (Seconds 58)

namesWhenToReturn :: TestTree
namesWhenToReturn = testCase "the refusal never says to return at once" $ do
  limiter <- newFixedWindow 1 (Seconds 60)
  _ <- admit limiter "web" (Instant 1000)
  refused <- admit limiter "web" (Instant 1059)
  refused @?= TooMany (Seconds 1)

startsAgainAfterTheWindow :: TestTree
startsAgainAfterTheWindow = testCase "a new window admits again" $ do
  limiter <- newFixedWindow 1 (Seconds 60)
  _ <- admit limiter "web" (Instant 1000)
  later <- admit limiter "web" (Instant 1060)
  later @?= Allowed

countsEachCallerApart :: TestTree
countsEachCallerApart = testCase "one caller does not spend another's" $ do
  limiter <- newFixedWindow 1 (Seconds 60)
  _ <- admit limiter "web" (Instant 1000)
  other <- admit limiter "app" (Instant 1000)
  other @?= Allowed

unlimitedAdmitsEverything :: TestTree
unlimitedAdmitsEverything = testCase "the open limiter refuses nothing" $ do
  outcome <- admit unlimited "web" (Instant 1000)
  outcome @?= Allowed
