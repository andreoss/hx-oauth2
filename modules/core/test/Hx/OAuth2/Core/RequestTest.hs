module Hx.OAuth2.Core.RequestTest (tests) where

import Data.Aeson (object, (.=))
import Data.Either (isRight)
import Data.List.NonEmpty qualified as NE
import Data.Text (Text)
import Data.Text qualified as T
import Hx.OAuth2.Core.Error (ErrorCode (..), OAuthError (..))
import Hx.OAuth2.Core.Request
import Hx.OAuth2.Core.Scope (renderScopes)
import Hx.OAuth2.Core.Types (
  ClientId (..),
  ResourceIndicator (..),
  StateValue (..),
 )
import Hx.OAuth2.Core.Validation (toEither)
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, testCase, (@?=))

verifier :: Text
verifier = "0123456789012345678901234567890123456789012"

challenge :: Text
challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

goodAuthorization :: [(Text, Text)]
goodAuthorization =
  [ ("response_type", "code")
  , ("client_id", "web")
  , ("redirect_uri", "https://client.example/cb")
  , ("scope", "read write")
  , ("state", "xyz")
  , ("code_challenge", challenge)
  , ("code_challenge_method", "S256")
  , ("resource", "https://api.example/one")
  , ("resource", "https://api.example/two")
  ]

goodToken :: [(Text, Text)]
goodToken =
  [ ("grant_type", "authorization_code")
  , ("code", "the-code")
  , ("redirect_uri", "https://client.example/cb")
  , ("code_verifier", verifier)
  , ("client_id", "web")
  ]

decodeAuth :: [(Text, Text)] -> Decoded AuthorizationRequest
decodeAuth = decodeAuthorizationRequest . fromPairs

faults :: Decoded a -> [(Maybe Text, ErrorCode)]
faults v = case toEither v of
  Right _ -> []
  Left es -> map (\e -> (requestErrorParam e, requestErrorCode e)) (NE.toList es)

tests :: TestTree
tests =
  testGroup
    "request"
    [ testGroup
        "authorization"
        [ decodesEverything
        , keepsRepeatedResources
        , defaultsScopeToNothing
        , refusesMissingClient
        , refusesDuplicateParam
        , refusesUnknownParam
        , refusesImplicit
        , refusesPlainChallenge
        , refusesShortChallenge
        , refusesBadRedirect
        , refusesBadScope
        , accumulatesFaults
        , refusesARelativeResource
        , refusesAResourceFragment
        , refusesAnUndecodableChallenge
        ]
    , testGroup
        "token"
        [ decodesExchange
        , refusesMissingVerifier
        , refusesUnknownGrant
        , refusesMissingCode
        ]
    , testGroup "mapping" [firstFaultDecidesTheCode, detailsAreJoined]
    , testGroup "registration" [decodesAKeySet]
    ]

decodesAKeySet :: TestTree
decodesAKeySet =
  testCase "a registration key set reaches the request" $
    fmap registeringKeys (either (const Nothing) Just (toEither decoded))
      @?= Just [key]
 where
  key = object ["kty" .= ("RSA" :: String), "n" .= ("abc" :: String)]
  decoded =
    decodeRegistration
      ( object
          [ "redirect_uris" .= (["https://client.example/cb"] :: [String])
          , "jwks" .= object ["keys" .= [key]]
          ]
      )

decodesEverything :: TestTree
decodesEverything =
  testCase "a complete request decodes" $
    fmap summary (toEither (decodeAuth goodAuthorization))
      @?= Right (ClientId "web", "read write", Just (StateValue "xyz"), 2)
 where
  summary r =
    ( requestedClient r
    , renderScopes (requestedScope r)
    , requestedState r
    , length (requestedResources r)
    )

keepsRepeatedResources :: TestTree
keepsRepeatedResources =
  testCase "resource may be given more than once" $
    fmap requestedResources (toEither (decodeAuth goodAuthorization))
      @?= Right
        [ ResourceIndicator "https://api.example/one"
        , ResourceIndicator "https://api.example/two"
        ]

defaultsScopeToNothing :: TestTree
defaultsScopeToNothing =
  testCase "an absent scope is the empty set" $
    fmap (renderScopes . requestedScope) (toEither (decodeAuth without))
      @?= Right ""
 where
  without = filter ((/= "scope") . fst) goodAuthorization

refusesMissingClient :: TestTree
refusesMissingClient =
  testCase "a request without a client is refused" $
    faults (decodeAuth (filter ((/= "client_id") . fst) goodAuthorization))
      @?= [(Just "client_id", InvalidRequest)]

refusesDuplicateParam :: TestTree
refusesDuplicateParam =
  testCase "a repeated parameter is refused" $
    faults (decodeAuth (("state", "abc") : goodAuthorization))
      @?= [(Just "state", InvalidRequest)]

refusesUnknownParam :: TestTree
refusesUnknownParam =
  testCase "an unknown parameter is refused" $
    faults (decodeAuth (("extra", "1") : goodAuthorization))
      @?= [(Just "extra", InvalidRequest)]

refusesImplicit :: TestTree
refusesImplicit =
  testCase "an implicit response is not supported" $
    faults (decodeAuth (replace "response_type" "token" goodAuthorization))
      @?= [(Just "response_type", UnsupportedResponseType)]

refusesPlainChallenge :: TestTree
refusesPlainChallenge =
  testCase "the plain challenge method is refused" $
    faults (decodeAuth (replace "code_challenge_method" "plain" good))
      @?= [(Just "code_challenge_method", InvalidRequest)]
 where
  good = goodAuthorization

refusesShortChallenge :: TestTree
refusesShortChallenge =
  testCase "a short challenge is refused" $
    faults (decodeAuth (replace "code_challenge" "short" goodAuthorization))
      @?= [(Just "code_challenge", InvalidRequest)]

refusesBadRedirect :: TestTree
refusesBadRedirect =
  testCase "an unusable endpoint is refused" $
    faults (decodeAuth (replace "redirect_uri" "http://evil.example/cb" good))
      @?= [(Just "redirect_uri", InvalidRequest)]
 where
  good = goodAuthorization

refusesBadScope :: TestTree
refusesBadScope =
  testCase "a malformed scope is refused as such" $
    faults (decodeAuth (replace "scope" "read  write" goodAuthorization))
      @?= [(Just "scope", InvalidScope)]

accumulatesFaults :: TestTree
accumulatesFaults =
  testCase "every fault is reported at once" $
    length (faults (decodeAuth stripped)) @?= 3
 where
  stripped =
    ("state", "a")
      : ("state", "b")
      : filter
        ((`notElem` ["client_id", "code_challenge", "state"]) . fst)
        goodAuthorization

decodesExchange :: TestTree
decodesExchange =
  testCase "an exchange decodes" $
    assertBool
      "refused"
      (isRight (toEither (decodeTokenRequest (fromPairs goodToken))))

refusesMissingVerifier :: TestTree
refusesMissingVerifier =
  testCase "an exchange without a verifier is refused" $
    faults (decodeTokenRequest (fromPairs without))
      @?= [(Just "code_verifier", InvalidRequest)]
 where
  without = filter ((/= "code_verifier") . fst) goodToken

refusesUnknownGrant :: TestTree
refusesUnknownGrant =
  testCase "an unknown grant is refused as such" $
    faults (decodeTokenRequest (fromPairs (replace "grant_type" "magic" goodToken)))
      @?= [(Just "grant_type", UnsupportedGrantType)]

refusesMissingCode :: TestTree
refusesMissingCode =
  testCase "an exchange without a code is refused" $
    faults (decodeTokenRequest (fromPairs (filter ((/= "code") . fst) goodToken)))
      @?= [(Just "code", InvalidRequest)]

firstFaultDecidesTheCode :: TestTree
firstFaultDecidesTheCode =
  testCase "the answer carries the first code" $
    fmap errorCode (asError (decodeAuth (replace "scope" "a  b" goodAuthorization)))
      @?= Just InvalidScope

detailsAreJoined :: TestTree
detailsAreJoined =
  testCase "every detail reaches the description" $
    fmap errorDescription (asError (decodeAuth stripped))
      @?= Just (Just "client_id: missing; code_challenge: missing")
 where
  stripped =
    filter ((`notElem` ["client_id", "code_challenge"]) . fst) goodAuthorization

asError :: Decoded a -> Maybe OAuthError
asError v = case toEither v of
  Right _ -> Nothing
  Left es -> Just (toOAuthError es)

replace :: Text -> Text -> [(Text, Text)] -> [(Text, Text)]
replace k v = map (\(a, b) -> if a == k then (a, v) else (a, b))

refusesARelativeResource :: TestTree
refusesARelativeResource =
  testCase "a relative resource is refused" $
    faults (decodeAuth (asking "/api")) @?= [(Just "resource", InvalidTarget)]

refusesAResourceFragment :: TestTree
refusesAResourceFragment =
  testCase "a resource with a fragment is refused" $
    faults (decodeAuth (asking "https://api.example/#x"))
      @?= [(Just "resource", InvalidTarget)]

asking :: Text -> [(Text, Text)]
asking value =
  [pair | pair <- goodAuthorization, fst pair /= "resource"]
    <> [("resource", value)]

refusesAnUndecodableChallenge :: TestTree
refusesAnUndecodableChallenge =
  testCase "a challenge that cannot decode is refused" $
    faults (decodeAuth (replace "code_challenge" undecodable goodAuthorization))
      @?= [(Just "code_challenge", InvalidRequest)]
 where
  undecodable = T.replicate 45 "a"
