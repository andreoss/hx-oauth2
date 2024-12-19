module Hx.OAuth2.Server.Runtime
  ( App
  , application
  ) where

import Control.Monad.Error.Class (MonadError)
import Control.Monad.IO.Class (MonadIO (..))
import Data.ByteString (ByteString)
import Hx.OAuth2.Core.Entropy (MonadEntropy (..))
import Hx.OAuth2.Core.Time (Instant, MonadClock (..))
import Hx.OAuth2.Http.Api (api)
import Hx.OAuth2.Jose.Entropy ()
import Hx.OAuth2.Server.Http (Environment, handlers)
import Servant
  ( Application
  , Handler
  , ServerError
  , hoistServer
  , serve
  )

newtype App a = App {unApp :: Handler a}
  deriving newtype
    ( Applicative
    , Functor
    , Monad
    , MonadError ServerError
    , MonadIO
    )

instance MonadClock App where
  now = liftIO (now :: IO Instant)

instance MonadEntropy App where
  entropy n = liftIO (entropy n :: IO ByteString)

application :: Environment App -> Application
application environment =
  serve api (hoistServer api unApp (handlers environment))
