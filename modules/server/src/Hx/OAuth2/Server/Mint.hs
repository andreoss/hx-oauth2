module Hx.OAuth2.Server.Mint (
  Claims (..),
  Minter (..),
  opaque,
  signed,
  claimsOf,
) where

import Data.Aeson (Value, object, (.=))
import Data.Text (Text)
import Hx.OAuth2.Core.Detail (
  AuthorizationDetails,
  detailsList,
  detailsValue,
 )
import Hx.OAuth2.Core.Entropy (MonadEntropy)
import Hx.OAuth2.Core.Scope (Scopes)
import Hx.OAuth2.Core.Scope qualified as Scope
import Hx.OAuth2.Core.Time (Instant (..))
import Hx.OAuth2.Core.Types (
  Acr (..),
  ClientId (..),
  Issuer (..),
  Jti (..),
  ResourceIndicator (..),
  Subject (..),
 )
import Hx.OAuth2.Jose.Keys (SigningKey)
import Hx.OAuth2.Jose.Sign (signCompact)
import Hx.OAuth2.Server.Issue (freshSecret)

data Claims = Claims
  { claimIssuer :: Issuer
  , claimSubject :: Subject
  , claimAudience :: [ResourceIndicator]
  , claimClient :: ClientId
  , claimActor :: Maybe ClientId
  , claimScope :: Scopes
  , claimIssuedAt :: Instant
  , claimExpiry :: Instant
  , claimIdentifier :: Jti
  , claimConfirmation :: Maybe Text
  , claimDetails :: AuthorizationDetails
  , claimContext :: Maybe Acr
  , claimAuthenticatedAt :: Maybe Instant
  }
  deriving stock (Eq, Show)

newtype Minter m = Minter
  { mintAccess :: Claims -> m (Either Text Text)
  }

opaque :: (MonadEntropy m) => Minter m
opaque = Minter (\_ -> Right <$> freshSecret)

signed :: (Applicative m) => SigningKey -> Minter m
signed key =
  Minter (pure . signCompact key "at+jwt" . claimsOf)

claimsOf :: Claims -> Value
claimsOf claims =
  object
    ( [ "iss" .= issuerName
      , "sub" .= subjectName (claimSubject claims)
      , "aud" .= audience
      , "client_id" .= clientName (claimClient claims)
      , "iat" .= secondsOf (claimIssuedAt claims)
      , "exp" .= secondsOf (claimExpiry claims)
      , "jti" .= identifier (claimIdentifier claims)
      ]
        <> ["scope" .= Scope.renderScopes (claimScope claims) | hasScope]
        <> [ "act" .= object ["sub" .= clientName actor]
           | Just actor <- [claimActor claims]
           ]
        <> [ "cnf" .= object ["jkt" .= bound]
           | Just bound <- [claimConfirmation claims]
           ]
        <> [ "authorization_details" .= detailsValue (claimDetails claims)
           | not (null (detailsList (claimDetails claims)))
           ]
        <> ["acr" .= contextOf context | Just context <- [claimContext claims]]
        <> [ "auth_time" .= secondsOf at
           | Just at <- [claimAuthenticatedAt claims]
           ]
    )
 where
  Issuer issuerName = claimIssuer claims
  subjectName (Subject s) = s
  clientName (ClientId c) = c
  identifier (Jti j) = j
  secondsOf (Instant t) = truncate t :: Int
  contextOf (Acr value) = value
  hasScope = not (Scope.isEmpty (claimScope claims))
  audience = case [r | ResourceIndicator r <- claimAudience claims] of
    [] -> [issuerName]
    named -> named
