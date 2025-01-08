module Hx.OAuth2.Server.Inspect (
  Inspection (..),
  inactive,
  introspect,
  revoke,
) where

import Control.Monad (forM_)
import Data.Text (Text)
import Hx.OAuth2.Core.Client (Client (..))
import Hx.OAuth2.Core.Detail (AuthorizationDetails, noDetails)
import Hx.OAuth2.Core.Error (
  ErrorCode (InvalidGrant),
  OAuthError,
  describe,
  oauthError,
 )
import Hx.OAuth2.Core.Request (TokenPresentation (..))
import Hx.OAuth2.Core.Scope (Scopes)
import Hx.OAuth2.Core.Time (Instant (..), MonadClock (..))
import Hx.OAuth2.Core.Types (
  ClientId,
  ResourceIndicator,
  Subject,
 )
import Hx.OAuth2.Server.Issue (fingerprintOf)
import Hx.OAuth2.Server.Token (Vault (..))
import Hx.OAuth2.Store.Ports (
  RefreshStore (..),
  StoredRefresh (..),
  StoredToken (..),
  TokenStore (..),
 )

data Inspection = Inspection
  { inspectedActive :: Bool
  , inspectedClient :: Maybe ClientId
  , inspectedSubject :: Maybe Subject
  , inspectedScope :: Maybe Scopes
  , inspectedResources :: [ResourceIndicator]
  , inspectedDetails :: AuthorizationDetails
  , inspectedExpiry :: Maybe Instant
  , inspectedKind :: Maybe Text
  }
  deriving stock (Eq, Show)

inactive :: Inspection
inactive =
  Inspection False Nothing Nothing Nothing [] noDetails Nothing Nothing

introspect
  :: (MonadClock m)
  => Vault m
  -> Client
  -> TokenPresentation
  -> m Inspection
introspect vault client presentation = do
  current <- now
  found <- findToken (vaultTokens vault) fingerprint current
  case found of
    Just held
      | tokenClient held == clientIdentifier client ->
          pure
            Inspection
              { inspectedActive = True
              , inspectedClient = Just (tokenClient held)
              , inspectedSubject = tokenSubject held
              , inspectedScope = Just (tokenScope held)
              , inspectedResources = tokenResources held
              , inspectedDetails = tokenDetails held
              , inspectedExpiry = Just (tokenExpiry held)
              , inspectedKind = Just "Bearer"
              }
    _ -> do
      renewal <- findRefresh (vaultRefresh vault) fingerprint current
      pure $ case renewal of
        Just held
          | refreshClient held == clientIdentifier client ->
              Inspection
                { inspectedActive = True
                , inspectedClient = Just (refreshClient held)
                , inspectedSubject = Just (refreshSubject held)
                , inspectedScope = Just (refreshScope held)
                , inspectedResources = refreshResources held
                , inspectedDetails = noDetails
                , inspectedExpiry = Just (refreshExpiry held)
                , inspectedKind = Just "refresh_token"
                }
        _ -> inactive
 where
  fingerprint = fingerprintOf (presentedToken presentation)

revoke
  :: (MonadClock m)
  => Vault m
  -> Client
  -> TokenPresentation
  -> m (Either OAuthError ())
revoke vault client presentation = do
  current <- now
  found <- findToken (vaultTokens vault) fingerprint current
  case found of
    Just held
      | tokenClient held /= clientIdentifier client -> pure (Left notYours)
      | otherwise -> Right <$> deleteToken (vaultTokens vault) fingerprint
    Nothing -> do
      renewal <- findRefresh (vaultRefresh vault) fingerprint current
      case renewal of
        Nothing -> pure (Right ())
        Just held
          | refreshClient held /= clientIdentifier client ->
              pure (Left notYours)
          | otherwise -> do
              tokens <- revokeFamily (vaultRefresh vault) (refreshFamily held)
              forM_ tokens (deleteToken (vaultTokens vault))
              pure (Right ())
 where
  fingerprint = fingerprintOf (presentedToken presentation)

notYours :: OAuthError
notYours = describe "the token was issued to another client" grant
 where
  grant = oauthError InvalidGrant
