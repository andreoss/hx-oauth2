module Hx.OAuth2.Server.Register (
  Registered (..),
  register,
  readRegistration,
  updateRegistration,
  forgetRegistration,
) where

import Data.Aeson (Value)
import Data.Maybe (isNothing)
import Data.Text (Text)
import Hx.OAuth2.Core.Client (
  AuthMethod (..),
  Client (..),
  GrantType (..),
  authMethodFromText,
  grantTypeFromText,
 )
import Hx.OAuth2.Core.Entropy (MonadEntropy)
import Hx.OAuth2.Core.Error (
  ErrorCode (..),
  OAuthError,
  describe,
  oauthError,
 )
import Hx.OAuth2.Core.Redirect (ValidRedirect, parseRedirect)
import Hx.OAuth2.Core.Request (RegistrationRequest (..))
import Hx.OAuth2.Core.Types (
  ClientId (..),
  ClientSecret (..),
  Fingerprint (..),
 )
import Hx.OAuth2.Jose.Digest (constantTimeEq, hashSecret)
import Hx.OAuth2.Server.Issue (fingerprintOf, freshSecret)
import Hx.OAuth2.Store.Ports (ClientStore (..))

data Registered = Registered
  { registeredIdentifier :: ClientId
  , registeredCredential :: Maybe ClientSecret
  , registeredAccessToken :: Text
  , registeredClient' :: Client
  }

register
  :: (MonadEntropy m)
  => ClientStore m
  -> RegistrationRequest
  -> m (Either OAuthError Registered)
register store request = case shaped request of
  Left reason -> pure (Left reason)
  Right (endpoints, grants, method, keys) -> do
    identifier <- freshSecret
    credential <- freshSecret
    access <- freshSecret
    let shared = ClientSecret credential
        client =
          Client
            { clientIdentifier = ClientId identifier
            , clientSecretHash =
                if holdsSecret method
                  then Just (hashSecret shared)
                  else Nothing
            , clientRedirects = endpoints
            , clientGrants = grants
            , clientScopes = registeringScope request
            , clientAuthMethod = method
            , clientLifetimes = Nothing
            , clientKeys = keys
            , clientSharedSecret =
                if method == ClientSecretJwt then Just shared else Nothing
            }
    saveClient store client (fingerprintOf access)
    pure
      ( Right
          Registered
            { registeredIdentifier = ClientId identifier
            , registeredCredential =
                if holdsSecret method then Just shared else Nothing
            , registeredAccessToken = access
            , registeredClient' = client
            }
      )

holdsSecret :: AuthMethod -> Bool
holdsSecret method =
  method `elem` [ClientSecretBasic, ClientSecretPost, ClientSecretJwt]

shaped
  :: RegistrationRequest
  -> Either OAuthError ([ValidRedirect], [GrantType], AuthMethod, [Value])
shaped request = do
  endpoints <- traverse endpoint (registeringRedirects request)
  grants <- traverse grant (registeringGrants request)
  method <- case registeringMethod request of
    Nothing -> Right ClientSecretBasic
    Just name -> case authMethodFromText name of
      Nothing -> Left (refusedMetadata "the authentication method is unknown")
      Just value -> Right value
  if null endpoints && AuthorizationCodeGrantType `elem` grants
    then Left (refusedRedirect "the code grant needs an endpoint")
    else
      if method == PrivateKeyJwt && null (registeringKeys request)
        then Left (refusedMetadata "the authentication method needs a key set")
        else
          Right
            ( endpoints
            , if null grants then [AuthorizationCodeGrantType] else grants
            , method
            , registeringKeys request
            )
 where
  endpoint raw = case parseRedirect raw of
    Left _ -> Left (refusedRedirect "the endpoint is not usable")
    Right value -> Right value
  grant name = case grantTypeFromText name of
    Nothing -> Left (refusedMetadata "the grant is unknown")
    Just value -> Right value

readRegistration
  :: (Monad m)
  => ClientStore m
  -> ClientId
  -> Text
  -> m (Either OAuthError Client)
readRegistration store identifier presented = do
  held <- registrationDigest store identifier
  found <- findClient store identifier
  pure $ case (held, found) of
    (Just digest, Just client)
      | matches digest presented -> Right client
    _ -> Left refusedToken
 where
  matches (Fingerprint digest) offered =
    case fingerprintOf offered of
      Fingerprint given -> constantTimeEq digest given

forgetRegistration
  :: (Monad m)
  => ClientStore m
  -> ClientId
  -> Text
  -> m (Either OAuthError ())
forgetRegistration store identifier presented = do
  outcome <- readRegistration store identifier presented
  case outcome of
    Left reason -> pure (Left reason)
    Right _ -> Right <$> forgetClient store identifier

refusedMetadata :: Text -> OAuthError
refusedMetadata detail = describe detail (oauthError InvalidClientMetadata)

refusedRedirect :: Text -> OAuthError
refusedRedirect detail = describe detail (oauthError InvalidRedirectUri)

refusedToken :: OAuthError
refusedToken = describe "the registration is not yours" (oauthError InvalidToken)

updateRegistration
  :: (Monad m)
  => ClientStore m
  -> ClientId
  -> Text
  -> RegistrationRequest
  -> m (Either OAuthError Client)
updateRegistration store identifier presented request = do
  outcome <- readRegistration store identifier presented
  case (outcome, shaped request) of
    (Left reason, _) -> pure (Left reason)
    (_, Left reason) -> pure (Left reason)
    (Right held, Right (endpoints, grants, method, keys)) -> do
      digest <- registrationDigest store identifier
      case digest of
        Nothing -> pure (Left refusedToken)
        Just kept
          | method == ClientSecretJwt && isNothing (clientSharedSecret held) ->
              pure
                ( Left
                    (refusedMetadata "the method needs a shared secret already held")
                )
          | otherwise -> do
              let replaced =
                    held
                      { clientRedirects = endpoints
                      , clientGrants = grants
                      , clientScopes = registeringScope request
                      , clientAuthMethod = method
                      , clientKeys = keys
                      }
              saveClient store replaced kept
              pure (Right replaced)
