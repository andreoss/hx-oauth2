module Hx.OAuth2.Core.RedirectTest (tests) where

import Data.Either (isLeft)
import Data.Text (Text)
import Hx.OAuth2.Core.Redirect
import Hx.OAuth2.Core.Types (RedirectUri (..))
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, testCase, (@?=))

tests :: TestTree
tests =
  testGroup
    "redirect"
    [ testGroup
        "accepts"
        [ acceptsHttps
        , acceptsLoopback
        , acceptsIpv6Loopback
        , acceptsPrivateScheme
        ]
    , testGroup
        "refuses"
        [ refusesPlainHttp
        , refusesLocalhostName
        , refusesFragment
        , refusesUserInfo
        , refusesRelative
        , refusesBareScheme
        ]
    , testGroup
        "matching"
        [ matchesExactly
        , refusesDifferentPath
        , refusesDifferentQuery
        , refusesTrailingSlash
        , refusesCaseChange
        , ignoresLoopbackPort
        , keepsLoopbackPath
        ]
    , testGroup
        "selection"
        [ refusesWhenNoneRegistered
        , defaultsToTheOnlyOne
        , requiresChoiceWhenSeveral
        , refusesUnregistered
        , acceptsRegistered
        ]
    ]

kindOf :: Text -> Either RedirectError RedirectKind
kindOf = fmap redirectKind . parseRedirect

matchOf :: Text -> Text -> Either RedirectError Bool
matchOf requested registered =
  matchesRegistered <$> parseRedirect requested <*> parseRedirect registered

choose
  :: [Text] -> Maybe Text -> Either RedirectError RedirectUri
choose registered requested = do
  rs <- traverse parseRedirect registered
  rq <- traverse parseRedirect requested
  redirectValue <$> selectRedirect rs rq

acceptsHttps :: TestTree
acceptsHttps =
  testCase "a secure endpoint is accepted" $
    kindOf "https://client.example/cb" @?= Right Secure

acceptsLoopback :: TestTree
acceptsLoopback =
  testCase "loopback over plain http is accepted" $
    kindOf "http://127.0.0.1:8080/cb" @?= Right Loopback

acceptsIpv6Loopback :: TestTree
acceptsIpv6Loopback =
  testCase "the ipv6 loopback literal is accepted" $
    kindOf "http://[::1]:8080/cb" @?= Right Loopback

acceptsPrivateScheme :: TestTree
acceptsPrivateScheme =
  testCase "a reverse dns scheme is accepted" $
    kindOf "com.example.app:/cb" @?= Right PrivateScheme

refusesPlainHttp :: TestTree
refusesPlainHttp =
  testCase "plain http off the loopback is refused" $
    kindOf "http://client.example/cb" @?= Left InsecureScheme

refusesLocalhostName :: TestTree
refusesLocalhostName =
  testCase "the loopback by name is refused" $
    kindOf "http://localhost:8080/cb" @?= Left InsecureScheme

refusesFragment :: TestTree
refusesFragment =
  testCase "a fragment is refused" $
    kindOf "https://client.example/cb#x" @?= Left CarriesFragment

refusesUserInfo :: TestTree
refusesUserInfo =
  testCase "user information is refused" $
    kindOf "https://user@client.example/cb" @?= Left CarriesUserInfo

refusesRelative :: TestTree
refusesRelative =
  testCase "a relative reference is refused" $
    kindOf "/cb" @?= Left NotAbsolute

refusesBareScheme :: TestTree
refusesBareScheme =
  testCase "a scheme without a dot is refused" $
    kindOf "myapp:/cb" @?= Left PrivateSchemeNotReverseDns

matchesExactly :: TestTree
matchesExactly =
  testCase "the same endpoint matches" $
    matchOf "https://client.example/cb" "https://client.example/cb"
      @?= Right True

refusesDifferentPath :: TestTree
refusesDifferentPath =
  testCase "another path does not match" $
    matchOf "https://client.example/other" "https://client.example/cb"
      @?= Right False

refusesDifferentQuery :: TestTree
refusesDifferentQuery =
  testCase "an added query does not match" $
    matchOf "https://client.example/cb?x=1" "https://client.example/cb"
      @?= Right False

refusesTrailingSlash :: TestTree
refusesTrailingSlash =
  testCase "a trailing slash does not match" $
    matchOf "https://client.example/cb/" "https://client.example/cb"
      @?= Right False

refusesCaseChange :: TestTree
refusesCaseChange =
  testCase "a change of case in the path does not match" $
    matchOf "https://client.example/CB" "https://client.example/cb"
      @?= Right False

ignoresLoopbackPort :: TestTree
ignoresLoopbackPort =
  testCase "the loopback port is not part of the match" $
    matchOf "http://127.0.0.1:54321/cb" "http://127.0.0.1:8080/cb"
      @?= Right True

keepsLoopbackPath :: TestTree
keepsLoopbackPath =
  testCase "the loopback path is part of the match" $
    matchOf "http://127.0.0.1:54321/other" "http://127.0.0.1:8080/cb"
      @?= Right False

refusesWhenNoneRegistered :: TestTree
refusesWhenNoneRegistered =
  testCase "a client without an endpoint is refused" $
    choose [] Nothing @?= Left NoRedirectRegistered

defaultsToTheOnlyOne :: TestTree
defaultsToTheOnlyOne =
  testCase "one registered endpoint needs no request" $
    choose ["https://client.example/cb"] Nothing
      @?= Right (RedirectUri "https://client.example/cb")

requiresChoiceWhenSeveral :: TestTree
requiresChoiceWhenSeveral =
  testCase "several endpoints require a request" $
    assertBool "accepted" . isLeft $
      choose ["https://client.example/cb", "https://client.example/alt"] Nothing

refusesUnregistered :: TestTree
refusesUnregistered =
  testCase "an unregistered endpoint is refused" $
    choose ["https://client.example/cb"] (Just "https://attacker.example/cb")
      @?= Left RedirectNotRegistered

acceptsRegistered :: TestTree
acceptsRegistered =
  testCase "a registered endpoint is answered on" $
    choose
      ["https://client.example/cb", "https://client.example/alt"]
      (Just "https://client.example/alt")
      @?= Right (RedirectUri "https://client.example/alt")
