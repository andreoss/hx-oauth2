module Hx.OAuth2.Store.Ports (
  ClientStore (..),
  StoredCode (..),
  CodeOutcome (..),
  CodeStore (..),
  StoredToken (..),
  TokenStore (..),
  StoredRefresh (..),
  RefreshOutcome (..),
  RefreshStore (..),
  DeviceState (..),
  StoredDevice (..),
  DevicePoll (..),
  DeviceStore (..),
  StoredRequest (..),
  RequestStore (..),
) where

import Data.Text (Text)
import Hx.OAuth2.Core.Client (Client)
import Hx.OAuth2.Core.Detail (AuthorizationDetails)
import Hx.OAuth2.Core.Scope (Scopes)
import Hx.OAuth2.Core.Time (Instant, Seconds)
import Hx.OAuth2.Core.Types (
  Acr,
  ClientId,
  CodeChallenge,
  FamilyId,
  Fingerprint,
  RedirectUri,
  ResourceIndicator,
  Subject,
  UserCode,
 )

data ClientStore m = ClientStore
  { findClient :: ClientId -> m (Maybe Client)
  , saveClient :: Client -> Fingerprint -> m ()
  , forgetClient :: ClientId -> m ()
  , registrationDigest :: ClientId -> m (Maybe Fingerprint)
  }

data StoredCode = StoredCode
  { codeClient :: ClientId
  , codeSubject :: Subject
  , codeRedirect :: Maybe RedirectUri
  , codeScope :: Scopes
  , codeChallenge :: CodeChallenge
  , codeResources :: [ResourceIndicator]
  , codeDetails :: AuthorizationDetails
  , codeContext :: Maybe Acr
  , codeAuthenticatedAt :: Maybe Instant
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
  , tokenActor :: Maybe ClientId
  , tokenSubject :: Maybe Subject
  , tokenScope :: Scopes
  , tokenResources :: [ResourceIndicator]
  , tokenDetails :: AuthorizationDetails
  , tokenContext :: Maybe Acr
  , tokenAuthenticatedAt :: Maybe Instant
  , tokenConfirmation :: Maybe Text
  , tokenExpiry :: Instant
  }
  deriving stock (Eq, Show)

data TokenStore m = TokenStore
  { saveToken :: Fingerprint -> StoredToken -> m ()
  , findToken :: Fingerprint -> Instant -> m (Maybe StoredToken)
  , deleteToken :: Fingerprint -> m ()
  }

data StoredRefresh = StoredRefresh
  { refreshClient :: ClientId
  , refreshSubject :: Subject
  , refreshScope :: Scopes
  , refreshResources :: [ResourceIndicator]
  , refreshFamily :: FamilyId
  , refreshExpiry :: Instant
  }
  deriving stock (Eq, Show)

data RefreshOutcome
  = RefreshFresh StoredRefresh
  | RefreshReplayed FamilyId
  | RefreshExpired
  | RefreshUnknown
  deriving stock (Eq, Show)

data RefreshStore m = RefreshStore
  { saveRefresh :: Fingerprint -> StoredRefresh -> m ()
  , findRefresh :: Fingerprint -> Instant -> m (Maybe StoredRefresh)
  , consumeRefresh :: Fingerprint -> Instant -> m RefreshOutcome
  , attachAccess :: FamilyId -> Fingerprint -> m ()
  , revokeFamily :: FamilyId -> m [Fingerprint]
  }

data DeviceState
  = DevicePending
  | DeviceApproved Subject
  | DeviceDenied
  deriving stock (Eq, Show)

data StoredDevice = StoredDevice
  { deviceClient :: ClientId
  , deviceScope :: Scopes
  , deviceResources :: [ResourceIndicator]
  , deviceUserCode :: UserCode
  , deviceState :: DeviceState
  , deviceInterval :: Seconds
  , devicePolledAt :: Maybe Instant
  , deviceExpiry :: Instant
  }
  deriving stock (Eq, Show)

data DevicePoll
  = DeviceWaiting
  | DevicePollingTooFast
  | DeviceGranted StoredDevice
  | DeviceRefused
  | DeviceGone
  deriving stock (Eq, Show)

data DeviceStore m = DeviceStore
  { saveDevice :: Fingerprint -> StoredDevice -> m ()
  , pollDevice :: Fingerprint -> Instant -> m DevicePoll
  , decideDevice :: UserCode -> DeviceState -> m Bool
  }

data StoredRequest = StoredRequest
  { requestClient :: ClientId
  , requestParams :: [(Text, Text)]
  , requestExpiry :: Instant
  }
  deriving stock (Eq, Show)

data RequestStore m = RequestStore
  { saveRequest :: Fingerprint -> StoredRequest -> m ()
  , readRequest :: Fingerprint -> Instant -> m (Maybe StoredRequest)
  , consumeRequest :: Fingerprint -> Instant -> m (Maybe StoredRequest)
  }
