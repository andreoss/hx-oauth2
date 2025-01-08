module Hx.OAuth2.Server.Trade (
  trade,
) where

import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Hx.OAuth2.Core.Client (Client (..))
import Hx.OAuth2.Core.Detail (noDetails)
import Hx.OAuth2.Core.Entropy (MonadEntropy)
import Hx.OAuth2.Core.Error (
  ErrorCode (..),
  OAuthError,
  describe,
  oauthError,
 )
import Hx.OAuth2.Core.Request (ExchangeRequest (..))
import Hx.OAuth2.Core.Scope qualified as Scope
import Hx.OAuth2.Core.Time (Lifetimes, MonadClock (..))
import Hx.OAuth2.Core.Types (
  Audience (..),
  FamilyId (..),
  ResourceIndicator (..),
  Sensitive (..),
 )
import Hx.OAuth2.Server.Issue (fingerprintOf, freshSecret)
import Hx.OAuth2.Server.Token (
  Grant (..),
  Issued (..),
  Vault (..),
  issue,
 )
import Hx.OAuth2.Store.Ports (StoredToken (..), TokenStore (..))

issuedType :: Maybe Text
issuedType = Just "urn:ietf:params:oauth:token-type:access_token"

trade
  :: (MonadClock m, MonadEntropy m)
  => Vault m
  -> Lifetimes
  -> Client
  -> ExchangeRequest
  -> m (Either OAuthError Issued)
trade vault lifetimes client request = do
  current <- now
  subject <- findToken (vaultTokens vault) subjectFingerprint current
  case subject of
    Nothing -> pure (Left (refusedSubject "the subject token is not usable"))
    Just held -> do
      actor <- traverse (lookupActor current) (exchangedActorToken request)
      case actor of
        Just Nothing -> pure (Left (refusedSubject "the actor token is not usable"))
        _
          | not (asked held `Scope.isSubsetOf` tokenScope held) ->
              pure (Left (wider "scope exceeds the subject token"))
          | not (targets `withinBounds` tokenResources held) ->
              pure (Left (unbound "the audience exceeds the subject token"))
          | otherwise -> do
              family <- FamilyId <$> freshSecret
              granted <-
                issue
                  vault
                  lifetimes
                  current
                  Grant
                    { grantFamily = family
                    , grantOwner = clientIdentifier client
                    , grantActor = fmap tokenClient (join' actor)
                    , grantSubject = tokenSubject held
                    , grantScope = asked held
                    , grantDetails = noDetails
                    , grantContext = Nothing
                    , grantAuthenticatedAt = Nothing
                    , grantResources =
                        if null targets then tokenResources held else targets
                    , grantRenewable = False
                    , grantConfirmation = Nothing
                    }
              pure (Right granted{issuedKind = issuedType})
 where
  subjectFingerprint =
    fingerprintOf (reveal (exchangedSubjectToken request))
  lookupActor current token =
    findToken (vaultTokens vault) (fingerprintOf (reveal token)) current
  join' = fromMaybe Nothing
  asked held = fromMaybe (tokenScope held) (exchangedAskedScope request)
  targets =
    exchangedTargets request
      <> [ResourceIndicator a | Audience a <- exchangedAudience request]
  withinBounds wanted held =
    null held || all (`elem` held) wanted
  refusedSubject detail = describe detail (oauthError InvalidGrant)
  wider detail = describe detail (oauthError InvalidScope)
  unbound detail = describe detail (oauthError InvalidTarget)
