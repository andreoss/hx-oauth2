module Main (main) where

import Hx.OAuth2.Http.EndpointTest qualified as EndpointTest
import Test.Tasty (defaultMain)

main :: IO ()
main = defaultMain EndpointTest.tests
