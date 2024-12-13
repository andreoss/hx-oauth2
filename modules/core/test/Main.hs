module Main (main) where

import qualified Hx.OAuth2.Core.ErrorTest as ErrorTest
import qualified Hx.OAuth2.Core.ScopeTest as ScopeTest
import qualified Hx.OAuth2.Core.TypesTest as TypesTest
import Test.Tasty (defaultMain, testGroup)

main :: IO ()
main = defaultMain (testGroup "core" [TypesTest.tests, ScopeTest.tests, ErrorTest.tests])
