module Main (main) where

import qualified Hx.OAuth2.Client.InteropTest as InteropTest
import qualified Hx.OAuth2.Client.RequestTest as RequestTest
import qualified Hx.OAuth2.Client.ResourceTest as ResourceTest
import Test.Tasty (defaultMain, testGroup)

main :: IO ()
main =
  defaultMain (testGroup "client" [RequestTest.tests, ResourceTest.tests, InteropTest.tests])
