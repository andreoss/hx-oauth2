module Main (main) where

import qualified Hx.OAuth2.Http.EndpointTest as EndpointTest
import Test.Tasty (defaultMain)

main :: IO ()
main = defaultMain EndpointTest.tests
