module Hx.OAuth2.Server.ClientAuth
  ( Presented (..)
  , presentedClient
  , authenticate
  ) where

import Data.Aeson (Value (..))
import qualified Data.Aeson.Key as Key
import qualified Data.Aeson.KeyMap as KeyMap
import Data.Text (Text)
import Hx.OAuth2.Core.Client
  ( AuthMethod (..)
  , Client (..)
  , SecretHash (..)
  )
import Hx.OAuth2.Core.Time
  ( Instant (..)
  , MonadClock (..)
  , hasExpired
  )
import Hx.OAuth2.Core.Error (ErrorCode (..), OAuthError, describe, oauthError)
import Hx.OAuth2.Core.Types
  ( ClientId (..)
  , ClientSecret (..)
  , Issuer (..)
  , Jti (..)
  , Sensitive (..)
  )
import Hx.OAuth2.Jose.Digest (hashSecret, verifySecret)
import Hx.OAuth2.Jose.Sign (verifyWithKey, verifyWithSecret)
import Hx.OAuth2.Server.Dpop (ReplayCache (..))
import Hx.OAuth2.Store.Ports (ClientStore (..))

data Presented
  = PresentedBasic ClientId ClientSecret
  | PresentedPost ClientId ClientSecret
  | PresentedAssertion ClientId Text
  | PresentedNone ClientId
  deriving stock (Show)

presentedClient :: Presented -> ClientId
presentedClient = \case
  PresentedBasic cid _ -> cid
  PresentedPost cid _ -> cid
  PresentedAssertion cid _ -> cid
  PresentedNone cid -> cid

rejected :: OAuthError
rejected = describe "client authentication failed" (oauthError InvalidClient)

authenticate
  :: (MonadClock m)
  => ClientStore m
  -> ReplayCache m
  -> Issuer
  -> Presented
  -> m (Either OAuthError Client)
authenticate store cache issuer presented = do
  found <- findClient store (presentedClient presented)
  case found of
    Nothing -> pure (Left (decoy presented))
    Just client
      | not (methodMatches presented (clientAuthMethod client)) ->
          pure (Left rejected)
      | otherwise -> case (presented, clientSecretHash client) of
          (PresentedNone _, Nothing) -> pure (Right client)
          (PresentedBasic _ secret, Just stored) ->
            pure (verified client stored secret)
          (PresentedPost _ secret, Just stored) ->
            pure (verified client stored secret)
          (PresentedAssertion _ assertion, _) ->
            asserted cache issuer client assertion
          _ -> pure (Left rejected)

methodMatches :: Presented -> AuthMethod -> Bool
methodMatches presented method = case (presented, method) of
  (PresentedBasic _ _, ClientSecretBasic) -> True
  (PresentedPost _ _, ClientSecretPost) -> True
  (PresentedAssertion _ _, PrivateKeyJwt) -> True
  (PresentedAssertion _ _, ClientSecretJwt) -> True
  (PresentedNone _, NoAuthentication) -> True
  _ -> False

verified :: Client -> SecretHash -> ClientSecret -> Either OAuthError Client
verified client stored secret =
  if verifySecret stored secret then Right client else Left rejected

decoy :: Presented -> OAuthError
decoy presented = case presented of
  PresentedAssertion _ _ -> rejected
  PresentedNone _ -> rejected
  PresentedBasic _ secret -> against secret
  PresentedPost _ secret -> against secret
 where
  against secret =
    seq (verifySecret (hashSecret (ClientSecret "")) secret) rejected

asserted
  :: (MonadClock m)
  => ReplayCache m
  -> Issuer
  -> Client
  -> Text
  -> m (Either OAuthError Client)
asserted cache issuer client assertion = do
  current <- now
  case claimsOfAssertion client assertion of
    Left _ -> pure (Left rejected)
    Right claims -> case wellFormed issuer client current claims of
      Left reason -> pure (Left reason)
      Right identifier -> do
        fresh <- rememberProof cache identifier current
        pure (if fresh then Right client else Left rejected)

claimsOfAssertion :: Client -> Text -> Either Text Value
claimsOfAssertion client assertion = case clientAuthMethod client of
  PrivateKeyJwt -> firstRight (map attempt (clientKeys client))
  ClientSecretJwt -> case clientSharedSecret client of
    Nothing -> Left "the client holds no shared secret"
    Just secret -> verifyWithSecret (reveal secret) assertion
  _ -> Left "the method does not take an assertion"
 where
  attempt key = verifyWithKey key Nothing assertion
  firstRight outcomes = case [value | Right value <- outcomes] of
    value : _ -> Right value
    [] -> Left "the assertion does not verify"

wellFormed
  :: Issuer -> Client -> Instant -> Value -> Either OAuthError Jti
wellFormed (Issuer name) client current claims = do
  issuedBy <- text "iss"
  subject <- text "sub"
  audience <- text "aud"
  expiry <- number "exp"
  identifier <- text "jti"
  if issuedBy /= named || subject /= named
    then Left rejected
    else
      if audience /= name && audience /= name <> "/token"
        then Left rejected
        else
          if hasExpired (Instant (fromIntegral expiry)) current
            then Left rejected
            else Right (Jti identifier)
 where
  ClientId named = clientIdentifier client
  text name' = case claims of
    Object members -> case KeyMap.lookup (Key.fromText name') members of
      Just (String value) -> Right value
      _ -> Left rejected
    _ -> Left rejected
  number name' = case claims of
    Object members -> case KeyMap.lookup (Key.fromText name') members of
      Just (Number value) -> Right (truncate value :: Int)
      _ -> Left rejected
    _ -> Left rejected
