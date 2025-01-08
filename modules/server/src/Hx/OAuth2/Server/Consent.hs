module Hx.OAuth2.Server.Consent (
  Decision (..),
  Consent (..),
  permissive,
) where

import Hx.OAuth2.Core.Client (Client)
import Hx.OAuth2.Core.Scope (Scopes)
import Hx.OAuth2.Core.Time (Instant)
import Hx.OAuth2.Core.Types (Acr, Subject)

data Decision
  = Agreed Scopes (Maybe Acr) (Maybe Instant)
  | Refused
  deriving stock (Eq, Show)

data Consent m = Consent
  { presentSubject :: m (Maybe Subject)
  , decisionOf :: Subject -> Client -> Scopes -> m Decision
  }

permissive :: (Applicative m) => m (Maybe Subject) -> Consent m
permissive subject =
  Consent
    { presentSubject = subject
    , decisionOf = \_ _ asked -> pure (Agreed asked Nothing Nothing)
    }
