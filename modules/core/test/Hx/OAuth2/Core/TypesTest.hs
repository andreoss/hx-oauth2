module Hx.OAuth2.Core.TypesTest (tests) where

import Data.List (isInfixOf)
import Data.Text qualified as T
import Hx.OAuth2.Core.Types
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase, (@?=))
import Test.Tasty.QuickCheck (testProperty, (===))

tests :: TestTree
tests =
  testGroup
    "types"
    [ testGroup "sensitive" [revealRoundTrips, showHidesMaterial, showNamesType]
    , testGroup "plain" [showKeepsMaterial, orderingIsTextual]
    ]

revealRoundTrips :: TestTree
revealRoundTrips = testProperty "reveal returns what was wrapped" $ \s ->
  let t = T.pack s
   in reveal (ClientSecret t) === t

showHidesMaterial :: TestTree
showHidesMaterial = testProperty "show never carries the material" $ \s ->
  let t = T.pack ('x' : s)
      rendered =
        concat
          [ show (ClientSecret t)
          , show (AuthorizationCode t)
          , show (AccessToken t)
          , show (RefreshToken t)
          , show (DeviceCode t)
          , show (CodeVerifier t)
          ]
   in not (T.unpack t `isInfixOf` rendered)

showNamesType :: TestTree
showNamesType =
  testCase "show names the type and redacts" $
    show (AccessToken "opaque") @?= "AccessToken <redacted>"

showKeepsMaterial :: TestTree
showKeepsMaterial =
  testCase "plain identifiers show their value" $
    show (ClientId "web") @?= "ClientId \"web\""

orderingIsTextual :: TestTree
orderingIsTextual =
  testCase "ordering follows the underlying text" $
    compare (Scope "a") (Scope "b") @?= LT
