module Hx.OAuth2.Core.ValidationTest (tests) where

import Hx.OAuth2.Core.Validation
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase, (@?=))
import Test.Tasty.QuickCheck (testProperty, (===))

tests :: TestTree
tests =
  testGroup
    "validation"
    [ accumulates
    , keepsTheValue
    , identityLaw
    , compositionLaw
    , roundTripsThroughEither
    ]

accumulates :: TestTree
accumulates =
  testCase "both failures are reported" $
    toEither (const <$> failing "a" <*> failing "b") @?= Left ["a", "b"]
 where
  failing e = failure [e] :: Validation [String] Int

keepsTheValue :: TestTree
keepsTheValue =
  testCase "a passing check keeps its value" $
    toEither (validate ["no" :: String] (> 0) (1 :: Int)) @?= Right 1

identityLaw :: TestTree
identityLaw = testProperty "the identity law holds" $ \a ->
  (pure id <*> ok a) === ok a
 where
  ok = pure :: Int -> Validation [String] Int

compositionLaw :: TestTree
compositionLaw = testProperty "the composition law holds" $ \a ->
  let u = pure (+ 1) :: Validation [String] (Int -> Int)
      v = pure (* 2) :: Validation [String] (Int -> Int)
      w = pure a :: Validation [String] Int
   in (pure (.) <*> u <*> v <*> w) === (u <*> (v <*> w))

roundTripsThroughEither :: TestTree
roundTripsThroughEither = testProperty "either is the same decision" $ \e ->
  toEither (fromEither (e :: Either [String] Int)) === e
