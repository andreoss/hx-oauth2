module Hx.OAuth2.Server.ClientAuth
  ( Presented (..)
  , presentedClient
  , authenticate
  ) where

import Hx.OAuth2.Core.Client
  ( AuthMethod (..)
  , Client (..)
  , SecretHash (..)
  )
import Hx.OAuth2.Core.Error (ErrorCode (..), OAuthError, describe, oauthError)
import Hx.OAuth2.Core.Types (ClientId, ClientSecret (..))
import Hx.OAuth2.Jose.Digest (hashSecret, verifySecret)
import Hx.OAuth2.Store.Ports (ClientStore (..))

data Presented
  = PresentedBasic ClientId ClientSecret
  | PresentedPost ClientId ClientSecret
  | PresentedNone ClientId
  deriving stock (Show)

presentedClient :: Presented -> ClientId
presentedClient = \case
  PresentedBasic cid _ -> cid
  PresentedPost cid _ -> cid
  PresentedNone cid -> cid

rejected :: OAuthError
rejected = describe "client authentication failed" (oauthError InvalidClient)

authenticate
  :: (Monad m) => ClientStore m -> Presented -> m (Either OAuthError Client)
authenticate store presented = do
  found <- findClient store (presentedClient presented)
  pure $ case found of
    Nothing -> Left (decoy presented)
    Just client
      | not (methodMatches presented (clientAuthMethod client)) -> Left rejected
      | otherwise -> case (presented, clientSecretHash client) of
          (PresentedNone _, Nothing) -> Right client
          (PresentedBasic _ secret, Just stored) -> verified client stored secret
          (PresentedPost _ secret, Just stored) -> verified client stored secret
          _ -> Left rejected

methodMatches :: Presented -> AuthMethod -> Bool
methodMatches presented method = case (presented, method) of
  (PresentedBasic _ _, ClientSecretBasic) -> True
  (PresentedPost _ _, ClientSecretPost) -> True
  (PresentedNone _, NoAuthentication) -> True
  _ -> False

verified :: Client -> SecretHash -> ClientSecret -> Either OAuthError Client
verified client stored secret =
  if verifySecret stored secret then Right client else Left rejected

decoy :: Presented -> OAuthError
decoy presented = case presented of
  PresentedNone _ -> rejected
  PresentedBasic _ secret -> against secret
  PresentedPost _ secret -> against secret
 where
  against secret =
    seq (verifySecret (hashSecret (ClientSecret "")) secret) rejected
