module Main (main) where

import Hx.OAuth2.Client.InteropTest qualified as InteropTest
import Hx.OAuth2.Client.RequestTest qualified as RequestTest
import Hx.OAuth2.Client.ResourceTest qualified as ResourceTest
import Test.Tasty (defaultMain, testGroup)

main :: IO ()
main =
  defaultMain
    (testGroup "client" [RequestTest.tests, ResourceTest.tests, InteropTest.tests])
