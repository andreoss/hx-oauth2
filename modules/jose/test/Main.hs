module Main (main) where

import Hx.OAuth2.Jose.Base64Test qualified as Base64Test
import Hx.OAuth2.Jose.DigestTest qualified as DigestTest
import Hx.OAuth2.Jose.SignTest qualified as SignTest
import Test.Tasty (defaultMain, testGroup)

main :: IO ()
main =
  defaultMain
    (testGroup "jose" [Base64Test.tests, DigestTest.tests, SignTest.tests])
