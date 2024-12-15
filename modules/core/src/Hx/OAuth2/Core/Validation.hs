module Hx.OAuth2.Core.Validation
  ( Validation (..)
  , failure
  , validate
  , andThen
  , toEither
  , fromEither
  ) where

data Validation e a
  = Failure e
  | Success a
  deriving stock (Eq, Show, Functor)

instance (Semigroup e) => Applicative (Validation e) where
  pure = Success
  Failure a <*> Failure b = Failure (a <> b)
  Failure a <*> Success _ = Failure a
  Success _ <*> Failure b = Failure b
  Success f <*> Success a = Success (f a)

failure :: e -> Validation e a
failure = Failure

andThen :: Validation e a -> (a -> Validation e b) -> Validation e b
andThen v f = case v of
  Failure e -> Failure e
  Success a -> f a

validate :: e -> (a -> Bool) -> a -> Validation e a
validate e p a = if p a then Success a else Failure e

toEither :: Validation e a -> Either e a
toEither = \case
  Failure e -> Left e
  Success a -> Right a

fromEither :: Either e a -> Validation e a
fromEither = either Failure Success
