module Hx.OAuth2.Server.AuditTest (tests) where

import Data.Map.Strict qualified as Map
import Hx.OAuth2.Core.Types (ClientId (..))
import Hx.OAuth2.Server.Audit
import Hx.OAuth2.Server.Health
import Hx.OAuth2.Server.Observe
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase, (@?=))

tests :: TestTree
tests =
  testGroup
    "observation"
    [ keepsWhatHappened
    , keepsTheOrder
    , silentKeepsNothing
    , readyWhenNothingFails
    , notReadyWhenSomethingFails
    , healthyLeansOnNothing
    , meterTests
    ]

keepsWhatHappened :: TestTree
keepsWhatHappened = testCase "an event is kept" $ do
  (audit, kept) <- collected
  record audit (TokenWithdrawn (ClientId "web"))
  kept' <- kept
  kept' @?= [TokenWithdrawn (ClientId "web")]

keepsTheOrder :: TestTree
keepsTheOrder = testCase "events are kept in order" $ do
  (audit, kept) <- collected
  record audit (ClientRegistered (ClientId "one"))
  record audit (ClientRegistered (ClientId "two"))
  kept' <- kept
  kept' @?= [ClientRegistered (ClientId "one"), ClientRegistered (ClientId "two")]

silentKeepsNothing :: TestTree
silentKeepsNothing = testCase "the silent sink keeps nothing" $ do
  record silent (GrantReplayed (ClientId "web"))
  () @?= ()

readyWhenNothingFails :: TestTree
readyWhenNothingFails =
  testCase "everything ready is ready" $
    report [Dependency "store" Ready] @?= True

notReadyWhenSomethingFails :: TestTree
notReadyWhenSomethingFails =
  testCase "one failing is not ready" $
    report [Dependency "store" Ready, Dependency "keys" (Failing "gone")]
      @?= False

healthyLeansOnNothing :: TestTree
healthyLeansOnNothing = testCase "a server that leans on nothing is ready" $ do
  found <- probes healthy
  report found @?= True

meterTests :: TestTree
meterTests =
  testGroup
    "counters"
    [ countsWhatWasAnswered
    , countsEachOutcomeApart
    , uncountedCountsNothing
    ]

countsWhatWasAnswered :: TestTree
countsWhatWasAnswered = testCase "an answer is counted" $ do
  (meter, counts) <- newCounters
  counted meter "token" "authorization_code"
  counted meter "token" "authorization_code"
  held <- counts
  Map.lookup ("token", "authorization_code") held @?= Just 2

countsEachOutcomeApart :: TestTree
countsEachOutcomeApart = testCase "each outcome is counted apart" $ do
  (meter, counts) <- newCounters
  counted meter "token" "authorization_code"
  counted meter "token" "refresh_token"
  held <- counts
  Map.size held @?= 2

uncountedCountsNothing :: TestTree
uncountedCountsNothing = testCase "the open meter counts nothing" $ do
  counted uncounted "token" "authorization_code"
  () @?= ()
