module Main (main) where

import qualified Hx.OAuth2.Store.MemoryTest as MemoryTest
import Test.Tasty (defaultMain, testGroup)

main :: IO ()
main = defaultMain (testGroup "store" [MemoryTest.tests])
