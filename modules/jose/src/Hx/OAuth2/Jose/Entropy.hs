{-# OPTIONS_GHC -Wno-orphans #-}

module Hx.OAuth2.Jose.Entropy () where

import Crypto.Random (getRandomBytes)
import Hx.OAuth2.Core.Entropy (MonadEntropy (..))

instance MonadEntropy IO where
  entropy = getRandomBytes
