module Hx.OAuth2.Core.Entropy
  ( MonadEntropy (..)
  , tokenBytes
  ) where

import Data.ByteString (ByteString)

class (Monad m) => MonadEntropy m where
  entropy :: Int -> m ByteString

tokenBytes :: Int
tokenBytes = 32
