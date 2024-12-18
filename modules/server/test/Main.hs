module Main (main) where

import qualified Hx.OAuth2.Server.ClientAuthTest as ClientAuthTest
import Test.Tasty (defaultMain, testGroup)

main :: IO ()
main = defaultMain (testGroup "server" [ClientAuthTest.tests])
