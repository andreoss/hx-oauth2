module Hx.OAuth2.Server.Fake
  ( Fake
  , runFake
  , setNow
  ) where

import Control.Monad.IO.Class (MonadIO (..))
import Control.Monad.Trans.State.Strict
  ( StateT
  , evalStateT
  , get
  , modify'
  )
import qualified Data.ByteString as BS
import Hx.OAuth2.Core.Entropy (MonadEntropy (..))
import Hx.OAuth2.Core.Time (Instant (..), MonadClock (..))

data FakeState = FakeState
  { stateNow :: Instant
  , stateDraws :: Int
  }

newtype Fake a = Fake (StateT FakeState IO a)
  deriving newtype (Functor, Applicative, Monad, MonadIO)

instance MonadClock Fake where
  now = Fake (stateNow <$> get)

instance MonadEntropy Fake where
  entropy n = Fake $ do
    drawn <- stateDraws <$> get
    modify' (\s -> s{stateDraws = drawn + 1})
    pure (BS.replicate n (fromIntegral drawn))

runFake :: Instant -> Fake a -> IO a
runFake start (Fake action) = evalStateT action (FakeState start 0)

setNow :: Instant -> Fake ()
setNow t = Fake (modify' (\s -> s{stateNow = t}))
