module Main (main) where

import Hx.OAuth2.Server.AssertionTest qualified as AssertionTest
import Hx.OAuth2.Server.AuditTest qualified as AuditTest
import Hx.OAuth2.Server.AuthorizeTest qualified as AuthorizeTest
import Hx.OAuth2.Server.ClientAuthTest qualified as ClientAuthTest
import Hx.OAuth2.Server.DeviceTest qualified as DeviceTest
import Hx.OAuth2.Server.DirectTest qualified as DirectTest
import Hx.OAuth2.Server.DpopTest qualified as DpopTest
import Hx.OAuth2.Server.EndpointTest qualified as EndpointTest
import Hx.OAuth2.Server.InspectTest qualified as InspectTest
import Hx.OAuth2.Server.LimitTest qualified as LimitTest
import Hx.OAuth2.Server.RegisterTest qualified as RegisterTest
import Hx.OAuth2.Server.RenewTest qualified as RenewTest
import Hx.OAuth2.Server.ThreatTest qualified as ThreatTest
import Hx.OAuth2.Server.TokenTest qualified as TokenTest
import Hx.OAuth2.Server.TradeTest qualified as TradeTest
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
        , EndpointTest.tests
        ]
    )
