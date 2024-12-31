module Main (main) where

import qualified Hx.OAuth2.Client.InteropTest as InteropTest
import qualified Hx.OAuth2.Client.RequestTest as RequestTest
import Test.Tasty (defaultMain, testGroup)

main :: IO ()
main =
  defaultMain (testGroup "client" [RequestTest.tests, InteropTest.tests])
