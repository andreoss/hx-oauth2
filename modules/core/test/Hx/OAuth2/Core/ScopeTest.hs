module Hx.OAuth2.Core.ScopeTest (tests) where

import Data.Text qualified as T
import Hx.OAuth2.Core.Scope
import Hx.OAuth2.Core.Types (Scope (..))
import Test.Tasty (TestTree, testGroup)
import Test.Tasty.HUnit (assertBool, testCase, (@?=))
import Test.Tasty.QuickCheck (
  Arbitrary (..),
  elements,
  listOf,
  testProperty,
  (===),
  (==>),
 )

newtype Token = Token Scope
  deriving stock (Eq, Ord, Show)

instance Arbitrary Token where
  arbitrary =
    Token . Scope . T.pack
      <$> listOf1' (elements "abcdefghijklmnopqrstuvwxyz0123456789.:_-")
   where
    listOf1' g = (:) <$> g <*> listOf g

scopesOf :: [Token] -> Scopes
scopesOf = fromList . map (\(Token s) -> s)

tests :: TestTree
tests =
  testGroup
    "scope"
    [ testGroup
        "laws"
        [ unionAssociative
        , unionCommutative
        , unionIdempotent
        , emptyIsIdentity
        , subsetReflexive
        , intersectionBounds
        , differenceRemoves
        ]
    , testGroup
        "wire"
        [ roundTrips
        , rejectsSpaceRun
        , rejectsEmpty
        , rejectsQuote
        , rendersAscending
        , collapsesDuplicates
        ]
    ]

unionAssociative :: TestTree
unionAssociative = testProperty "union is associative" $ \a b c ->
  let (x, y, z) = (scopesOf a, scopesOf b, scopesOf c)
   in union x (union y z) === union (union x y) z

unionCommutative :: TestTree
unionCommutative = testProperty "union is commutative" $ \a b ->
  union (scopesOf a) (scopesOf b) === union (scopesOf b) (scopesOf a)

unionIdempotent :: TestTree
unionIdempotent = testProperty "union is idempotent" $ \a ->
  union (scopesOf a) (scopesOf a) === scopesOf a

emptyIsIdentity :: TestTree
emptyIsIdentity = testProperty "the empty set is the identity" $ \a ->
  union (scopesOf a) empty === scopesOf a

subsetReflexive :: TestTree
subsetReflexive = testProperty "every set contains itself" $ \a ->
  isSubsetOf (scopesOf a) (scopesOf a)

intersectionBounds :: TestTree
intersectionBounds = testProperty "intersection is below both sides" $ \a b ->
  let (x, y) = (scopesOf a, scopesOf b)
   in isSubsetOf (intersection x y) x && isSubsetOf (intersection x y) y

differenceRemoves :: TestTree
differenceRemoves = testProperty "difference shares nothing" $ \a b ->
  let (x, y) = (scopesOf a, scopesOf b)
   in isEmpty (intersection (difference x y) y)

roundTrips :: TestTree
roundTrips = testProperty "render then parse is the identity" $ \a ->
  let s = scopesOf a
   in not (isEmpty s) ==> parseScopes (renderScopes s) === Right s

rejectsSpaceRun :: TestTree
rejectsSpaceRun =
  testCase "a run of spaces is not a delimiter" $
    assertBool "accepted" (isLeft (parseScopes "read  write"))

rejectsEmpty :: TestTree
rejectsEmpty =
  testCase "an empty scope string is refused" $
    assertBool "accepted" (isLeft (parseScopes ""))

rejectsQuote :: TestTree
rejectsQuote =
  testCase "a quote is not a scope character" $
    assertBool "accepted" (isLeft (scopeFromText "re\"ad"))

rendersAscending :: TestTree
rendersAscending =
  testCase "rendering is ordered" $
    renderScopes (fromList ["write", "read"]) @?= "read write"

collapsesDuplicates :: TestTree
collapsesDuplicates =
  testCase "a repeated value is one value" $
    parseScopes "read read" @?= Right (singleton "read")

isLeft :: Either a b -> Bool
isLeft = either (const True) (const False)
