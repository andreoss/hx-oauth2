module Hx.OAuth2.Core.Error
  ( ErrorCode (..)
  , OAuthError (..)
  , oauthError
  , errorCodeText
  , errorCodeFromText
  , errorStatus
  , describe
  ) where

import Data.Text (Text)
import Hx.OAuth2.Core.Types (StateValue)

data ErrorCode
  = InvalidRequest
  | InvalidClient
  | InvalidGrant
  | UnauthorizedClient
  | UnsupportedGrantType
  | UnsupportedResponseType
  | InvalidScope
  | AccessDenied
  | ServerError
  | TemporarilyUnavailable
  | InvalidToken
  | InsufficientScope
  | AuthorizationPending
  | SlowDown
  | ExpiredToken
  | InvalidTarget
  | InvalidRedirectUri
  | InvalidClientMetadata
  | InvalidDpopProof
  | UseDpopNonce
  | InvalidAuthorizationDetails
  | InvalidRequestObject
  | RequestUriNotSupported
  | UnsupportedTokenType
  deriving stock (Eq, Ord, Show, Enum, Bounded)

data OAuthError = OAuthError
  { errorCode :: ErrorCode
  , errorDescription :: Maybe Text
  , errorUri :: Maybe Text
  , errorState :: Maybe StateValue
  }
  deriving stock (Eq, Show)

oauthError :: ErrorCode -> OAuthError
oauthError c = OAuthError c Nothing Nothing Nothing

describe :: Text -> OAuthError -> OAuthError
describe d e = e{errorDescription = Just d}

errorCodeText :: ErrorCode -> Text
errorCodeText = \case
  InvalidRequest -> "invalid_request"
  InvalidClient -> "invalid_client"
  InvalidGrant -> "invalid_grant"
  UnauthorizedClient -> "unauthorized_client"
  UnsupportedGrantType -> "unsupported_grant_type"
  UnsupportedResponseType -> "unsupported_response_type"
  InvalidScope -> "invalid_scope"
  AccessDenied -> "access_denied"
  ServerError -> "server_error"
  TemporarilyUnavailable -> "temporarily_unavailable"
  InvalidToken -> "invalid_token"
  InsufficientScope -> "insufficient_scope"
  AuthorizationPending -> "authorization_pending"
  SlowDown -> "slow_down"
  ExpiredToken -> "expired_token"
  InvalidTarget -> "invalid_target"
  InvalidRedirectUri -> "invalid_redirect_uri"
  InvalidClientMetadata -> "invalid_client_metadata"
  InvalidDpopProof -> "invalid_dpop_proof"
  UseDpopNonce -> "use_dpop_nonce"
  InvalidAuthorizationDetails -> "invalid_authorization_details"
  InvalidRequestObject -> "invalid_request_object"
  RequestUriNotSupported -> "request_uri_not_supported"
  UnsupportedTokenType -> "unsupported_token_type"

errorCodeFromText :: Text -> Maybe ErrorCode
errorCodeFromText t = lookup t table
 where
  table = [(errorCodeText c, c) | c <- [minBound .. maxBound]]

errorStatus :: ErrorCode -> Int
errorStatus = \case
  InvalidClient -> 401
  InvalidToken -> 401
  InsufficientScope -> 403
  AccessDenied -> 403
  ServerError -> 500
  TemporarilyUnavailable -> 503
  _ -> 400
