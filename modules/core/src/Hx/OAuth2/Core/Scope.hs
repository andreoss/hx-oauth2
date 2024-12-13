module Hx.OAuth2.Core.Scope
  ( Scopes
  , ScopeError (..)
  , empty
  , singleton
  , fromList
  , toList
  , isEmpty
  , member
  , isSubsetOf
  , union
  , intersection
  , difference
  , scopeFromText
  , parseScopes
  , renderScopes
  ) where

import Data.Set (Set)
import qualified Data.Set as Set
import Data.Text (Text)
import qualified Data.Text as T
import Hx.OAuth2.Core.Types (Scope (..))

newtype Scopes = Scopes (Set Scope)
  deriving stock (Eq, Ord, Show)
  deriving newtype (Semigroup, Monoid)

newtype ScopeError = InvalidScopeToken Text
  deriving stock (Eq, Show)

empty :: Scopes
empty = Scopes Set.empty

singleton :: Scope -> Scopes
singleton = Scopes . Set.singleton

fromList :: [Scope] -> Scopes
fromList = Scopes . Set.fromList

toList :: Scopes -> [Scope]
toList (Scopes s) = Set.toAscList s

isEmpty :: Scopes -> Bool
isEmpty (Scopes s) = Set.null s

member :: Scope -> Scopes -> Bool
member v (Scopes s) = Set.member v s

isSubsetOf :: Scopes -> Scopes -> Bool
isSubsetOf (Scopes a) (Scopes b) = Set.isSubsetOf a b

union :: Scopes -> Scopes -> Scopes
union (Scopes a) (Scopes b) = Scopes (Set.union a b)

intersection :: Scopes -> Scopes -> Scopes
intersection (Scopes a) (Scopes b) = Scopes (Set.intersection a b)

difference :: Scopes -> Scopes -> Scopes
difference (Scopes a) (Scopes b) = Scopes (Set.difference a b)

scopeFromText :: Text -> Either ScopeError Scope
scopeFromText t
  | T.null t = Left (InvalidScopeToken t)
  | T.all permitted t = Right (Scope t)
  | otherwise = Left (InvalidScopeToken t)
 where
  permitted c =
    c == '\x21' || (c >= '\x23' && c <= '\x5B') || (c >= '\x5D' && c <= '\x7E')

parseScopes :: Text -> Either ScopeError Scopes
parseScopes = fmap fromList . traverse scopeFromText . T.split (== ' ')
  . T.dropAround (== ' ')

renderScopes :: Scopes -> Text
renderScopes = T.unwords . map unScope . toList
 where
  unScope (Scope t) = t
