module Main (main) where

import qualified Hx.OAuth2.Server.AssertionTest as AssertionTest
import qualified Hx.OAuth2.Server.AuditTest as AuditTest
import qualified Hx.OAuth2.Server.AuthorizeTest as AuthorizeTest
import qualified Hx.OAuth2.Server.ClientAuthTest as ClientAuthTest
import qualified Hx.OAuth2.Server.DeviceTest as DeviceTest
import qualified Hx.OAuth2.Server.DirectTest as DirectTest
import qualified Hx.OAuth2.Server.DpopTest as DpopTest
import qualified Hx.OAuth2.Server.InspectTest as InspectTest
import qualified Hx.OAuth2.Server.LimitTest as LimitTest
import qualified Hx.OAuth2.Server.RegisterTest as RegisterTest
import qualified Hx.OAuth2.Server.RenewTest as RenewTest
import qualified Hx.OAuth2.Server.ThreatTest as ThreatTest
import qualified Hx.OAuth2.Server.TokenTest as TokenTest
import qualified Hx.OAuth2.Server.TradeTest as TradeTest
import Test.Tasty (defaultMain, testGroup)

main :: IO ()
main =
  defaultMain
    ( testGroup
        "server"
        [ ClientAuthTest.tests
        , AuthorizeTest.tests
        , TokenTest.tests
        , RenewTest.tests
        , InspectTest.tests
        , DirectTest.tests
        , DeviceTest.tests
        , TradeTest.tests
        , LimitTest.tests
        , DpopTest.tests
        , AssertionTest.tests
        , RegisterTest.tests
        , AuditTest.tests
        , ThreatTest.tests
        ]
    )
