module Main (main) where

import qualified Hx.OAuth2.Store.MemoryTest as MemoryTest
import qualified Hx.OAuth2.Store.RelationalTest as RelationalTest
import Test.Tasty (defaultMain, testGroup)

main :: IO ()
main = defaultMain (testGroup "store" [MemoryTest.tests, RelationalTest.tests])
