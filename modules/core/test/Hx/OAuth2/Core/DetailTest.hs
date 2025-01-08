module Hx.OAuth2.Core.DetailTest (tests) where

import Data.Text (Text)
import Hx.OAuth2.Core.Detail
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (testCase, (@?=))

payment :: Text
payment =
  "[{\"type\":\"payment\",\"locations\":[\"https://api.example\"],\
  \\"actions\":[\"initiate\"],\"amount\":\"10\"}]"

reading :: Text
reading = "[{\"type\":\"read\"}]"

tests :: TestTree
tests =
  testGroup
    "authorization details"
    [ readsTheType
    , readsTheLocations
    , readsTheActions
    , keepsWhatItDoesNotKnow
    , refusesSomethingElse
    , refusesAnElementWithoutAType
    , refusesAnElementThatIsNotAnObject
    , roundTrips
    , narrowingHolds
    , wideningDoesNot
    , nothingIsASubsetOfAnything
    ]

parsed :: Text -> Either DetailError AuthorizationDetails
parsed = parseDetails

readsTheType :: TestTree
readsTheType =
  testCase "the type is read" $
    fmap (map detailType . detailsList) (parsed payment) @?= Right ["payment"]

readsTheLocations :: TestTree
readsTheLocations =
  testCase "the locations are read" $
    fmap (concatMap detailLocations . detailsList) (parsed payment)
      @?= Right ["https://api.example"]

readsTheActions :: TestTree
readsTheActions =
  testCase "the actions are read" $
    fmap (concatMap detailActions . detailsList) (parsed payment)
      @?= Right ["initiate"]

keepsWhatItDoesNotKnow :: TestTree
keepsWhatItDoesNotKnow =
  testCase "an unknown member is kept" $
    fmap renderDetails (parsed payment) @?= Right rendered
 where
  rendered =
    "[{\"actions\":[\"initiate\"],\"amount\":\"10\",\
    \\"locations\":[\"https://api.example\"],\"type\":\"payment\"}]"

refusesSomethingElse :: TestTree
refusesSomethingElse =
  testCase "something that is not a list is refused" $
    parsed "{\"type\":\"read\"}" @?= Left NotAList

refusesAnElementWithoutAType :: TestTree
refusesAnElementWithoutAType =
  testCase "an element without a type is refused" $
    parsed "[{\"locations\":[]}]" @?= Left NoType

refusesAnElementThatIsNotAnObject :: TestTree
refusesAnElementThatIsNotAnObject =
  testCase "an element must be an object" $
    parsed "[\"read\"]" @?= Left NotAnObject

roundTrips :: TestTree
roundTrips =
  testCase "rendering then reading is the identity" $
    (parsed reading >>= parsed . renderDetails) @?= parsed reading

narrowingHolds :: TestTree
narrowingHolds =
  testCase "asking for less than was granted holds" $
    (isSubsetOf <$> parsed reading <*> both) @?= Right True
 where
  both = parsed "[{\"type\":\"read\"},{\"type\":\"write\"}]"

wideningDoesNot :: TestTree
wideningDoesNot =
  testCase "asking for more than was granted does not" $
    (isSubsetOf <$> both <*> parsed reading) @?= Right False
 where
  both = parsed "[{\"type\":\"read\"},{\"type\":\"write\"}]"

nothingIsASubsetOfAnything :: TestTree
nothingIsASubsetOfAnything =
  testCase "asking for nothing always holds" $
    fmap (isSubsetOf noDetails) (parsed reading) @?= Right True
