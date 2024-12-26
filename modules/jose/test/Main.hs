module Main (main) where

import qualified Hx.OAuth2.Jose.Base64Test as Base64Test
import qualified Hx.OAuth2.Jose.DigestTest as DigestTest
import qualified Hx.OAuth2.Jose.SignTest as SignTest
import Test.Tasty (defaultMain, testGroup)

main :: IO ()
main = defaultMain (testGroup "jose" [Base64Test.tests, DigestTest.tests, SignTest.tests])
