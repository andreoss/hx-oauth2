module Main (main) where

import Hx.OAuth2.Core.DetailTest qualified as DetailTest
import Hx.OAuth2.Core.ErrorTest qualified as ErrorTest
import Hx.OAuth2.Core.RedirectTest qualified as RedirectTest
import Hx.OAuth2.Core.RequestTest qualified as RequestTest
import Hx.OAuth2.Core.ScopeTest qualified as ScopeTest
import Hx.OAuth2.Core.TimeTest qualified as TimeTest
import Hx.OAuth2.Core.TypesTest qualified as TypesTest
import Hx.OAuth2.Core.ValidationTest qualified as ValidationTest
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
        , DetailTest.tests
        ]
    )
