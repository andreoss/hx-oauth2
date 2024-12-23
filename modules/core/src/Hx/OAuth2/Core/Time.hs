module Hx.OAuth2.Core.Time
  ( Instant (..)
  , Seconds (..)
  , MonadClock (..)
  , Lifetimes (..)
  , defaultLifetimes
  , expiresAt
  , hasExpired
  , withinSkew
  ) where

import Data.Time.Clock.POSIX (POSIXTime, getPOSIXTime)

newtype Instant = Instant POSIXTime
  deriving stock (Show)
  deriving newtype (Eq, Ord)

newtype Seconds = Seconds Int
  deriving stock (Show)
  deriving newtype (Eq, Ord, Num)

class (Monad m) => MonadClock m where
  now :: m Instant

instance MonadClock IO where
  now = Instant <$> getPOSIXTime

data Lifetimes = Lifetimes
  { authorizationCodeTtl :: Seconds
  , accessTokenTtl :: Seconds
  , refreshTokenTtl :: Seconds
  , deviceCodeTtl :: Seconds
  , devicePollInterval :: Seconds
  , clockSkew :: Seconds
  }
  deriving stock (Eq, Show)

defaultLifetimes :: Lifetimes
defaultLifetimes =
  Lifetimes
    { authorizationCodeTtl = Seconds 60
    , accessTokenTtl = Seconds 600
    , refreshTokenTtl = Seconds 2592000
    , deviceCodeTtl = Seconds 600
    , devicePollInterval = Seconds 5
    , clockSkew = Seconds 60
    }

expiresAt :: Instant -> Seconds -> Instant
expiresAt (Instant t) (Seconds s) = Instant (t + fromIntegral s)

hasExpired :: Instant -> Instant -> Bool
hasExpired deadline current = current > deadline

withinSkew :: Seconds -> Instant -> Instant -> Bool
withinSkew (Seconds s) (Instant claimed) (Instant current) =
  abs (claimed - current) <= fromIntegral s
