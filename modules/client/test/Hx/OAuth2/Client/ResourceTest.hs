module Hx.OAuth2.Client.ResourceTest (tests) where

import Data.Text (Text)
import qualified Data.Text as T
import Hx.OAuth2.Client.Resource
import qualified Hx.OAuth2.Core.Scope as Scope
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, testCase, (@?=))

tests :: TestTree
tests =
  testGroup
    "resource guard"
    [ testGroup
        "bearer"
        [ takesTheCredential
        , takesItWhateverTheCase
        , takesNothingElse
        , takesNothingWhenAbsent
        ]
    , testGroup
        "challenge"
        [ namesTheRealm
        , namesTheFault
        , namesTheScopeWanted
        , saysLittleWhenNoneWasOffered
        ]
    ]

headers :: Text -> [(Text, Text)]
headers value = [("Authorization", value)]

takesTheCredential :: TestTree
takesTheCredential = testCase "a bearer credential is taken" $
  bearerOf (headers "Bearer abc") @?= Just "abc"

takesItWhateverTheCase :: TestTree
takesItWhateverTheCase = testCase "the scheme is read whatever its case" $
  bearerOf [("authorization", "bearer abc")] @?= Just "abc"

takesNothingElse :: TestTree
takesNothingElse = testCase "another scheme is not taken" $
  bearerOf (headers "Basic abc") @?= Nothing

takesNothingWhenAbsent :: TestTree
takesNothingWhenAbsent = testCase "nothing is taken when nothing is sent" $
  bearerOf [] @?= Nothing

namesTheRealm :: TestTree
namesTheRealm = testCase "the challenge names a realm" $
  assertBool "no realm" $
    T.isInfixOf "Bearer realm=" (renderChallenge (Challenge Nothing "x" Scope.empty))

namesTheFault :: TestTree
namesTheFault = testCase "the challenge names the fault" $
  assertBool "no fault" $
    T.isInfixOf "error=\"invalid_token\"" rendered
      && T.isInfixOf "error_description=\"it is not active\"" rendered
 where
  rendered =
    renderChallenge (Challenge (Just "invalid_token") "it is not active" Scope.empty)

namesTheScopeWanted :: TestTree
namesTheScopeWanted = testCase "the challenge names what was wanted" $
  assertBool "no scope" (T.isInfixOf "scope=\"read write\"" rendered)
 where
  rendered =
    renderChallenge
      ( Challenge
          (Just "insufficient_scope")
          "more is needed"
          (Scope.fromList ["read", "write"])
      )

saysLittleWhenNoneWasOffered :: TestTree
saysLittleWhenNoneWasOffered = testCase "no fault is named when none is known" $
  renderChallenge (Challenge Nothing "a credential is needed" Scope.empty)
    @?= "Bearer realm=\"resource\""
