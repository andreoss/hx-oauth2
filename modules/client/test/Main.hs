module Main (main) where

import qualified Hx.OAuth2.Client.InteropTest as InteropTest
import Test.Tasty (defaultMain)

main :: IO ()
main = defaultMain InteropTest.tests
