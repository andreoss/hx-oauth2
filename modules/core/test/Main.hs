module Main (main) where

import qualified Hx.OAuth2.Core.ErrorTest as ErrorTest
import qualified Hx.OAuth2.Core.RedirectTest as RedirectTest
import qualified Hx.OAuth2.Core.RequestTest as RequestTest
import qualified Hx.OAuth2.Core.ScopeTest as ScopeTest
import qualified Hx.OAuth2.Core.TimeTest as TimeTest
import qualified Hx.OAuth2.Core.TypesTest as TypesTest
import qualified Hx.OAuth2.Core.ValidationTest as ValidationTest
import Test.Tasty (defaultMain, testGroup)

main :: IO ()
main =
  defaultMain
    ( testGroup
        "core"
        [ TypesTest.tests
        , ValidationTest.tests
        , ScopeTest.tests
        , ErrorTest.tests
        , TimeTest.tests
        , RedirectTest.tests
        , RequestTest.tests
        ]
    )
