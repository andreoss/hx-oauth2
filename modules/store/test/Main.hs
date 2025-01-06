module Main (main) where

import Hx.OAuth2.Store.MemoryTest qualified as MemoryTest
import Hx.OAuth2.Store.RelationalTest qualified as RelationalTest
import Test.Tasty (defaultMain, testGroup)

main :: IO ()
main = defaultMain (testGroup "store" [MemoryTest.tests, RelationalTest.tests])
