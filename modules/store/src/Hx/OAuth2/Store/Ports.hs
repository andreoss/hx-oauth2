module Hx.OAuth2.Store.Ports
  ( ClientStore (..)
  , StoredCode (..)
  , CodeOutcome (..)
  , CodeStore (..)
  , StoredToken (..)
  , TokenStore (..)
  ) where

import Hx.OAuth2.Core.Client (Client)
import Hx.OAuth2.Core.Scope (Scopes)
import Hx.OAuth2.Core.Time (Instant)
import Hx.OAuth2.Core.Types
  ( ClientId
  , CodeChallenge
  , Fingerprint
  , RedirectUri
  , ResourceIndicator
  , Subject
  )

newtype ClientStore m = ClientStore
  { findClient :: ClientId -> m (Maybe Client)
  }

data StoredCode = StoredCode
  { codeClient :: ClientId
  , codeSubject :: Subject
  , codeRedirect :: Maybe RedirectUri
  , codeScope :: Scopes
  , codeChallenge :: CodeChallenge
  , codeResources :: [ResourceIndicator]
  , codeExpiry :: Instant
  }
  deriving stock (Eq, Show)

data CodeOutcome
  = CodeFresh StoredCode
  | CodeReplayed [Fingerprint]
  | CodeExpired
  | CodeUnknown
  deriving stock (Eq, Show)

data CodeStore m = CodeStore
  { saveCode :: Fingerprint -> StoredCode -> m ()
  , consumeCode :: Fingerprint -> Instant -> m CodeOutcome
  , recordIssued :: Fingerprint -> Fingerprint -> m ()
  }

data StoredToken = StoredToken
  { tokenClient :: ClientId
  , tokenSubject :: Maybe Subject
  , tokenScope :: Scopes
  , tokenResources :: [ResourceIndicator]
  , tokenExpiry :: Instant
  }
  deriving stock (Eq, Show)

data TokenStore m = TokenStore
  { saveToken :: Fingerprint -> StoredToken -> m ()
  , findToken :: Fingerprint -> Instant -> m (Maybe StoredToken)
  , deleteToken :: Fingerprint -> m ()
  }
