module Hx.OAuth2.Server.Health
  ( Condition (..)
  , Dependency (..)
  , Probe (..)
  , healthy
  , report
  ) where

import Data.Text (Text)

data Condition
  = Ready
  | Failing Text
  deriving stock (Eq, Show)

data Dependency = Dependency
  { dependencyName :: Text
  , dependencyCondition :: Condition
  }
  deriving stock (Eq, Show)

newtype Probe m = Probe
  { probes :: m [Dependency]
  }

healthy :: (Applicative m) => Probe m
healthy = Probe (pure [])

report :: [Dependency] -> Bool
report = all ((== Ready) . dependencyCondition)
