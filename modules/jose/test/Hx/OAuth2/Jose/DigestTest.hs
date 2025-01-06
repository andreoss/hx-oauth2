module Hx.OAuth2.Jose.DigestTest (tests) where

import Hx.OAuth2.Core.Types (
  ClientSecret (..),
  CodeChallenge (..),
  CodeVerifier (..),
 )
import Hx.OAuth2.Jose.Base64 (encodeBase64Url)
import Hx.OAuth2.Jose.Digest
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase, (@?=))

tests :: TestTree
tests =
  testGroup
    "digest"
    [ knownDigest
    , knownChallenge
    , secretVerifies
    , wrongSecretFails
    , comparisonAgrees
    ]

knownDigest :: TestTree
knownDigest =
  testCase "the digest of nothing is as published" $
    encodeBase64Url (sha256Text "")
      @?= "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"

knownChallenge :: TestTree
knownChallenge =
  testCase "the proof key vector is reproduced" $
    challengeOf (CodeVerifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
      @?= CodeChallenge "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

secretVerifies :: TestTree
secretVerifies =
  testCase "a stored secret verifies" $
    verifySecret (hashSecret (ClientSecret "s3cret")) (ClientSecret "s3cret")
      @?= True

wrongSecretFails :: TestTree
wrongSecretFails =
  testCase "another secret does not verify" $
    verifySecret (hashSecret (ClientSecret "s3cret")) (ClientSecret "other")
      @?= False

comparisonAgrees :: TestTree
comparisonAgrees =
  testCase "constant time comparison agrees with equality" $
    (constantTimeEq a a, constantTimeEq a b) @?= (True, False)
 where
  a = sha256Text "one"
  b = sha256Text "two"
