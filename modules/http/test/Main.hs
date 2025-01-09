module Main (main) where

import Hx.OAuth2.Http.EndpointTest qualified as EndpointTest
import Hx.OAuth2.Http.WireTest qualified as WireTest
import Test.Tasty (defaultMain, testGroup)

main :: IO ()
main = defaultMain (testGroup "http" [WireTest.tests, EndpointTest.tests])
