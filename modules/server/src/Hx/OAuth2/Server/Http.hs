module Hx.OAuth2.Server.Http (
  Environment (..),
  handlers,
  tokenResponseOf,
) where

import Control.Monad (unless)
import Control.Monad.Error.Class (MonadError (..))
import Data.Aeson (Value (..), decodeStrict, encode)
import Data.Aeson.KeyMap qualified as KeyMap
import Data.Bifunctor (bimap)
import Data.ByteString.Char8 qualified as BC
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Hx.OAuth2.Core.Client (
  Client (..),
  GrantType (..),
  allowsGrant,
  authMethodText,
  grantTypeText,
  lifetimesFor,
 )
import Hx.OAuth2.Core.Detail (detailsList, detailsValue)
import Hx.OAuth2.Core.Entropy (MonadEntropy)
import Hx.OAuth2.Core.Error (
  ErrorCode (
    AccessDenied,
    InvalidClient,
    InvalidRequest,
    InvalidToken,
    TemporarilyUnavailable,
    UnauthorizedClient
  ),
  OAuthError (..),
  describe,
  errorCodeText,
  errorStatus,
  oauthError,
 )
import Hx.OAuth2.Core.Redirect (appendQuery, redirectValue)
import Hx.OAuth2.Core.Request (
  AuthorizationCodeRequest (..),
  DeviceRequest (..),
  Params,
  RefreshRequest (..),
  TokenRequest (..),
  decodeAuthorizationRequest,
  decodeDeviceAuthorization,
  decodeRegistration,
  decodeTokenPresentation,
  decodeTokenRequest,
  fromPairs,
  pairsOfParams,
  paramValue,
  toOAuthError,
 )
import Hx.OAuth2.Core.Scope qualified as Scope
import Hx.OAuth2.Core.Time (
  Instant (..),
  Lifetimes,
  MonadClock (..),
  Seconds (..),
 )
import Hx.OAuth2.Core.Types (
  ClientId (..),
  ClientSecret (..),
  Issuer (..),
  RedirectUri (..),
  ResourceIndicator (..),
  Scope (..),
  Sensitive (..),
  StateValue (..),
  Subject (..),
  UserCode (..),
 )
import Hx.OAuth2.Core.Validation (Validation (..))
import Hx.OAuth2.Http.Api (
  Accepted,
  Api,
  Begun,
  Described,
  Enrolled,
  Guarded,
  Inspected,
  Issued',
  Published,
  Redirected,
  Withdrawn,
 )
import Hx.OAuth2.Http.Wire (
  DeviceResponse (..),
  HealthResponse (..),
  IntrospectionResponse (..),
  Metadata (..),
  PushedResponse (..),
  RegistrationResponse (..),
  ResourceMetadata (..),
  TokenResponse (..),
  errorResponseOf,
 )
import Hx.OAuth2.Jose.Base64 (decodeBase64, decodeBase64Url)
import Hx.OAuth2.Jose.Keys (KeySet, renderKeySet)
import Hx.OAuth2.Server.Audit (Audit (..), Event (..))
import Hx.OAuth2.Server.Authorize (
  Granted (..),
  Refusal (..),
  authorize,
 )
import Hx.OAuth2.Server.ClientAuth (
  Presented (..),
  authenticate,
  presentedClient,
 )
import Hx.OAuth2.Server.Consent (Consent (..))
import Hx.OAuth2.Server.Device (Began (..), begin, poll)
import Hx.OAuth2.Server.Dpop (
  Proof (..),
  ReplayCache,
  checkProof,
 )
import Hx.OAuth2.Server.Health (
  Condition (..),
  Dependency (..),
  Probe (..),
  report,
 )
import Hx.OAuth2.Server.Inspect (
  Inspection (..),
  introspect,
  revoke,
 )
import Hx.OAuth2.Server.Limit (
  Allowance (..),
  Limiter (..),
 )
import Hx.OAuth2.Server.Observe (Meter (..))
import Hx.OAuth2.Server.Pushed (Pushed (..), pull, push)
import Hx.OAuth2.Server.Register (
  Registered (..),
  forgetRegistration,
  readRegistration,
  register,
  updateRegistration,
 )
import Hx.OAuth2.Server.Token (
  Issued (..),
  Vault (..),
  exchange,
  grantDirectly,
  renew,
 )
import Hx.OAuth2.Server.Trade (trade)
import Hx.OAuth2.Store.Ports (ClientStore, DeviceStore, RequestStore)
import Network.HTTP.Types (Query, urlDecode)
import Servant (
  NoContent (..),
  ServerError (..),
  ServerT,
  addHeader,
  (:<|>) (..),
 )

data Environment m = Environment
  { environmentClients :: ClientStore m
  , environmentVault :: Vault m
  , environmentLifetimes :: Lifetimes
  , environmentConsent :: Consent m
  , environmentDevices :: DeviceStore m
  , environmentLimiter :: Limiter m
  , environmentKeys :: KeySet
  , environmentAudit :: Audit m
  , environmentProbe :: Probe m
  , environmentMeter :: Meter m
  , environmentProofs :: ReplayCache m
  , environmentPushed :: RequestStore m
  , environmentIssuer :: Issuer
  , environmentScopes :: Scope.Scopes
  }

type Serving m =
  (MonadClock m, MonadEntropy m, MonadError ServerError m)

handlers :: (Serving m) => Environment m -> ServerT Api m
handlers environment =
  authorizeHandler environment
    :<|> tokenHandler environment
    :<|> introspectHandler environment
    :<|> revokeHandler environment
    :<|> deviceHandler environment
    :<|> pushedHandler environment
    :<|> registerHandler environment
    :<|> registrationHandler environment
    :<|> updateHandler environment
    :<|> forgetHandler environment
    :<|> keysHandler environment
    :<|> healthHandler environment
    :<|> resourceHandler environment
    :<|> metadataHandler environment

authorizeHandler :: (Serving m) => Environment m -> Query -> m Redirected
authorizeHandler environment query = do
  given <- pulled environment (pairsOf query)
  answered environment given

pulled :: (Serving m) => Environment m -> [(Text, Text)] -> m [(Text, Text)]
pulled environment given = case lookup "request_uri" given of
  Nothing -> pure given
  Just uri -> case lookup "client_id" given of
    Nothing -> refuse (malformed "client_id is missing")
    Just identifier
      | any ((`notElem` ["request_uri", "client_id"]) . fst) given ->
          refuse (malformed "a pushed request takes nothing else")
      | otherwise -> do
          outcome <- pull (environmentPushed environment) (ClientId identifier) uri
          either refuse pure outcome

answered :: (Serving m) => Environment m -> [(Text, Text)] -> m Redirected
answered environment given =
  case decodeAuthorizationRequest (fromPairs given) of
    Failure faults -> refuse (toOAuthError faults)
    Success request -> do
      subject <- presentSubject (environmentConsent environment)
      case subject of
        Nothing -> refuse (describe "no end user" (oauthError AccessDenied))
        Just who -> do
          outcome <-
            authorize
              (environmentClients environment)
              (vaultCodes (environmentVault environment))
              (environmentConsent environment)
              (environmentLifetimes environment)
              who
              request
          case outcome of
            Left (Direct e) -> refuse e
            Left (ViaRedirect redirect state e) ->
              redirected
                ( appendQuery
                    redirect
                    ( ("iss", named (environmentIssuer environment))
                        : faultParams e state
                    )
                )
            Right granted ->
              redirected
                ( appendQuery
                    (grantedRedirect granted)
                    ( ("code", reveal (grantedCode granted))
                        : ("iss", named (environmentIssuer environment))
                        : stateParam (grantedState granted)
                    )
                )

tokenHandler
  :: (Serving m)
  => Environment m
  -> Maybe Text
  -> Maybe Text
  -> Params
  -> m Issued'
tokenHandler environment header proof params = do
  client <- authenticated environment header params
  binding <- bound environment proof
  case decodeTokenRequest params of
    Failure faults -> refuse (toOAuthError faults)
    Success grant -> do
      case claimedClient grant of
        Just claimed
          | claimed /= clientIdentifier client ->
              refuse (malformed "the client does not match the credentials")
        _ -> pure ()
      unless (allowsGrant (grantOf grant) client) $
        refuse
          (describe "grant not registered" (oauthError UnauthorizedClient))
      let lifetimes = lifetimesFor (environmentLifetimes environment) client
      outcome <- case grant of
        AuthorizationCodeGrant request ->
          exchange vault lifetimes client binding request
        RefreshGrant request -> renew vault lifetimes client request
        ClientCredentialsGrant request ->
          grantDirectly vault lifetimes client request
        DeviceGrant request ->
          poll vault (environmentDevices environment) lifetimes client request
        ExchangeGrant request -> trade vault lifetimes client request
      issued <- either refuse pure outcome
      record
        (environmentAudit environment)
        (TokenIssued (clientIdentifier client) Nothing (grantTypeText (grantOf grant)))
      counted (environmentMeter environment) "token" (grantTypeText (grantOf grant))
      pure
        (addHeader "no-store" (addHeader "no-cache" (tokenResponseOf issued)))
 where
  vault = environmentVault environment

claimedClient :: TokenRequest -> Maybe ClientId
claimedClient = \case
  AuthorizationCodeGrant request -> exchangedClient request
  RefreshGrant request -> renewedClient request
  ClientCredentialsGrant _ -> Nothing
  DeviceGrant request -> polledClient request
  ExchangeGrant _ -> Nothing

grantOf :: TokenRequest -> GrantType
grantOf = \case
  AuthorizationCodeGrant _ -> AuthorizationCodeGrantType
  RefreshGrant _ -> RefreshTokenGrantType
  ClientCredentialsGrant _ -> ClientCredentialsGrantType
  DeviceGrant _ -> DeviceCodeGrantType
  ExchangeGrant _ -> TokenExchangeGrantType

bound :: (Serving m) => Environment m -> Maybe Text -> m (Maybe Text)
bound _ Nothing = pure Nothing
bound environment (Just compact) = do
  outcome <-
    checkProof
      (environmentProofs environment)
      (environmentLifetimes environment)
      "POST"
      (named (environmentIssuer environment) <> "/token")
      compact
  proof <- either refuse pure outcome
  pure (Just (proofThumbprint proof))

tokenResponseOf :: Issued -> TokenResponse
tokenResponseOf issued =
  TokenResponse
    { responseAccessToken = reveal (issuedAccessToken issued)
    , responseTokenType =
        maybe "Bearer" (const "DPoP") (issuedBinding issued)
    , responseExpiresIn = case issuedExpiresIn issued of Seconds n -> n
    , responseRefreshToken = fmap reveal (issuedRefreshToken issued)
    , responseIssuedTokenType = issuedKind issued
    , responseScope =
        if Scope.isEmpty (issuedScope issued)
          then Nothing
          else Just (Scope.renderScopes (issuedScope issued))
    }

credentialsOf :: Maybe Text -> Params -> Either OAuthError Presented
credentialsOf header params = case paramValue "client_assertion" params of
  Just assertion -> case paramValue "client_assertion_type" params of
    Just "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" ->
      case claimedIssuer assertion of
        Nothing -> Left (malformed "the assertion names no client")
        Just cid -> Right (PresentedAssertion cid assertion)
    _ -> Left (malformed "the assertion type is not supported")
  Nothing -> plainCredentials header params

claimedIssuer :: Text -> Maybe ClientId
claimedIssuer assertion = case T.splitOn "." assertion of
  _ : payload : _ -> case decodeBase64Url payload of
    Right raw -> case decodeStrict raw of
      Just (Object members) -> case KeyMap.lookup "iss" members of
        Just (String value) -> Just (ClientId value)
        _ -> Nothing
      _ -> Nothing
    Left _ -> Nothing
  _ -> Nothing

plainCredentials :: Maybe Text -> Params -> Either OAuthError Presented
plainCredentials header params =
  case (basicOf header, paramValue "client_secret" params) of
    (Just _, Just _) -> Left (malformed "two authentication mechanisms")
    (Just (Left e), Nothing) -> Left e
    (Just (Right presented), Nothing) -> Right presented
    (Nothing, Just secret) -> case paramValue "client_id" params of
      Nothing -> Left (malformed "client_id is missing")
      Just cid -> Right (PresentedPost (ClientId cid) (ClientSecret secret))
    (Nothing, Nothing) -> case paramValue "client_id" params of
      Nothing -> Left (rejectedClient "no client was identified")
      Just cid -> Right (PresentedNone (ClientId cid))

basicOf :: Maybe Text -> Maybe (Either OAuthError Presented)
basicOf Nothing = Nothing
basicOf (Just raw) = case T.splitAt 6 raw of
  (prefix, encoded)
    | T.toLower prefix == "basic " -> Just (decodePair encoded)
  _ -> Just (Left (rejectedClient "unsupported authentication scheme"))
 where
  decodePair encoded = case decodeBase64 (T.strip encoded) of
    Left _ -> Left (rejectedClient "credentials are not readable")
    Right bytes -> case T.breakOn ":" (TE.decodeUtf8 bytes) of
      (_, "") -> Left (rejectedClient "credentials are not a pair")
      (name, value) ->
        Right
          ( PresentedBasic
              (ClientId (formDecode name))
              (ClientSecret (formDecode (T.drop 1 value)))
          )

formDecode :: Text -> Text
formDecode = TE.decodeUtf8 . urlDecode True . BC.pack . T.unpack

named :: Issuer -> Text
named (Issuer name) = name

faultParams :: OAuthError -> Maybe StateValue -> [(Text, Text)]
faultParams e state =
  ("error", errorCodeText (errorCode e))
    : maybe [] (\d -> [("error_description", d)]) (errorDescription e)
      <> stateParam state

stateParam :: Maybe StateValue -> [(Text, Text)]
stateParam = maybe [] (\(StateValue s) -> [("state", s)])

pairsOf :: Query -> [(Text, Text)]
pairsOf = map (bimap TE.decodeUtf8 (maybe "" TE.decodeUtf8))

malformed :: Text -> OAuthError
malformed detail = describe detail (oauthError InvalidRequest)

rejectedClient :: Text -> OAuthError
rejectedClient detail = describe detail (oauthError InvalidClient)

redirected :: (Monad m) => Text -> m Redirected
redirected location =
  pure (addHeader location (addHeader "no-store" (addHeader "no-cache" "")))

refuse :: (MonadError ServerError m) => OAuthError -> m a
refuse e =
  throwError
    ServerError
      { errHTTPCode = errorStatus (errorCode e)
      , errReasonPhrase = T.unpack (errorCodeText (errorCode e))
      , errBody = encode (errorResponseOf e)
      , errHeaders =
          [ ("Content-Type", "application/json;charset=UTF-8")
          , ("Cache-Control", "no-store")
          , ("Pragma", "no-cache")
          ]
            <> challenge
      }
 where
  challenge =
    [ ("WWW-Authenticate", "Basic realm=\"client\"")
    | errorCode e == InvalidClient
    ]

introspectHandler
  :: (Serving m) => Environment m -> Maybe Text -> Params -> m Inspected
introspectHandler environment header params = do
  client <- authenticated environment header params
  case decodeTokenPresentation params of
    Failure faults -> refuse (toOAuthError faults)
    Success presentation -> do
      seen <- introspect (environmentVault environment) client presentation
      pure
        ( addHeader
            "no-store"
            (addHeader "no-cache" (inspectionOf (environmentIssuer environment) seen))
        )

revokeHandler
  :: (Serving m) => Environment m -> Maybe Text -> Params -> m Withdrawn
revokeHandler environment header params = do
  client <- authenticated environment header params
  case decodeTokenPresentation params of
    Failure faults -> refuse (toOAuthError faults)
    Success presentation -> do
      outcome <- revoke (environmentVault environment) client presentation
      _ <- either refuse pure outcome
      pure (addHeader "no-store" NoContent)

metadataHandler :: (Serving m) => Environment m -> m Described
metadataHandler environment =
  pure
    ( addHeader
        "public, max-age=3600"
        (describedBy issuer (environmentScopes environment))
    )
 where
  issuer = environmentIssuer environment

keysHandler :: (Serving m) => Environment m -> m Published
keysHandler environment =
  pure
    ( addHeader
        "public, max-age=3600"
        (renderKeySet (environmentKeys environment))
    )

authenticated
  :: (Serving m) => Environment m -> Maybe Text -> Params -> m Client
authenticated environment header params = do
  presented <- either refuse pure (credentialsOf header params)
  admitted environment (presentedClient presented)
  outcome <-
    authenticate
      (environmentClients environment)
      (environmentProofs environment)
      (environmentIssuer environment)
      presented
  case outcome of
    Left reason -> do
      record
        (environmentAudit environment)
        (AuthenticationFailed (presentedClient presented))
      counted (environmentMeter environment) "authentication" "refused"
      refuse reason
    Right client -> pure client

admitted :: (Serving m) => Environment m -> ClientId -> m ()
admitted environment (ClientId key) = do
  current <- now
  allowance <- admit (environmentLimiter environment) key current
  case allowance of
    Allowed -> pure ()
    TooMany (Seconds after) ->
      throwError
        ServerError
          { errHTTPCode = 429
          , errReasonPhrase = "too many requests"
          , errBody = encode (errorResponseOf overAsked)
          , errHeaders =
              [ ("Content-Type", "application/json;charset=UTF-8")
              , ("Cache-Control", "no-store")
              , ("Retry-After", BC.pack (show after))
              ]
          }

overAsked :: OAuthError
overAsked = describe "asked too often" (oauthError TemporarilyUnavailable)

inspectionOf :: Issuer -> Inspection -> IntrospectionResponse
inspectionOf (Issuer name) seen =
  IntrospectionResponse
    { introspectedActive = inspectedActive seen
    , introspectedScope = fmap Scope.renderScopes (inspectedScope seen)
    , introspectedClient = fmap (\(ClientId c) -> c) (inspectedClient seen)
    , introspectedSubject = fmap (\(Subject s) -> s) (inspectedSubject seen)
    , introspectedExpiry = fmap secondsOf (inspectedExpiry seen)
    , introspectedTokenType = inspectedKind seen
    , introspectedIssuer =
        if inspectedActive seen then Just name else Nothing
    , introspectedAudience =
        [r | ResourceIndicator r <- inspectedResources seen]
    , introspectedDetails =
        if null (detailsList (inspectedDetails seen))
          then Nothing
          else Just (detailsValue (inspectedDetails seen))
    }
 where
  secondsOf (Instant t) = truncate t

describedBy :: Issuer -> Scope.Scopes -> Metadata
describedBy (Issuer name) offered =
  Metadata
    { metadataIssuer = name
    , metadataAuthorizationEndpoint = name <> "/authorize"
    , metadataTokenEndpoint = name <> "/token"
    , metadataIntrospectionEndpoint = name <> "/introspect"
    , metadataRevocationEndpoint = name <> "/revoke"
    , metadataDeviceEndpoint = name <> "/device_authorization"
    , metadataKeysUri = name <> "/jwks"
    , metadataRegistrationEndpoint = name <> "/register"
    , metadataPushedEndpoint = name <> "/par"
    , metadataResponseTypes = ["code"]
    , metadataGrantTypes = map grantTypeText [minBound .. maxBound]
    , metadataAuthMethods = map authMethodText [minBound .. maxBound]
    , metadataChallengeMethods = ["S256"]
    , metadataScopes = [shown | Scope shown <- Scope.toList offered]
    , metadataIssuerParameter = True
    }

deviceHandler
  :: (Serving m) => Environment m -> Maybe Text -> Params -> m Begun
deviceHandler environment header params = do
  client <- authenticated environment header params
  case decodeDeviceAuthorization params of
    Failure faults -> refuse (toOAuthError faults)
    Success request -> do
      outcome <-
        begin
          (environmentDevices environment)
          (environmentLifetimes environment)
          client
          request
      began <- either refuse pure outcome
      pure
        ( addHeader
            "no-store"
            ( addHeader
                "no-cache"
                (deviceResponseOf (environmentIssuer environment) began)
            )
        )

deviceResponseOf :: Issuer -> Began -> DeviceResponse
deviceResponseOf (Issuer name) began =
  DeviceResponse
    { deviceResponseCode = reveal (beganDeviceCode began)
    , deviceResponseUserCode = shown
    , deviceResponseVerification = verification
    , deviceResponseVerificationComplete =
        verification <> "?user_code=" <> shown
    , deviceResponseExpiresIn = secondsOf (beganExpiresIn began)
    , deviceResponseInterval = secondsOf (beganInterval began)
    }
 where
  UserCode shown = beganUserCode began
  verification = name <> "/device"
  secondsOf (Seconds n) = n

resourceHandler :: (Serving m) => Environment m -> m Guarded
resourceHandler environment =
  pure
    ( addHeader
        "public, max-age=3600"
        ResourceMetadata
          { resourceIdentifier = named (environmentIssuer environment)
          , resourceAuthorizationServers = [named (environmentIssuer environment)]
          , resourceScopes = []
          , resourceBearerMethods = ["header"]
          }
    )

healthHandler :: (Serving m) => Environment m -> m HealthResponse
healthHandler environment = do
  found <- probes (environmentProbe environment)
  pure
    HealthResponse
      { healthReady = report found
      , healthDependencies =
          [ (dependencyName one, rendered (dependencyCondition one))
          | one <- found
          ]
      }
 where
  rendered condition = case condition of
    Ready -> "pass"
    Failing reason -> "fail: " <> reason

pushedHandler
  :: (Serving m) => Environment m -> Maybe Text -> Params -> m Accepted
pushedHandler environment header params = do
  client <- authenticated environment header params
  accepted <-
    push
      (environmentPushed environment)
      (environmentLifetimes environment)
      client
      (pairsOfParams params)
  pure (addHeader "no-store" (pushedResponseOf accepted))

pushedResponseOf :: Pushed -> PushedResponse
pushedResponseOf accepted =
  PushedResponse
    { pushedResponseUri = pushedUri accepted
    , pushedResponseExpiresIn = case pushedExpiresIn accepted of
        Seconds n -> n
    }

registerHandler :: (Serving m) => Environment m -> Value -> m Enrolled
registerHandler environment document =
  case decodeRegistration document of
    Failure faults -> refuse (toOAuthError faults)
    Success request -> do
      outcome <- register (environmentClients environment) request
      registered <- either refuse pure outcome
      pure
        ( addHeader
            "no-store"
            (enrolmentOf (environmentIssuer environment) (Just registered))
        )

registrationHandler
  :: (Serving m) => Environment m -> Text -> Maybe Text -> m Enrolled
registrationHandler environment identifier header = do
  presented <- either refuse pure (bearerOf header)
  outcome <-
    readRegistration
      (environmentClients environment)
      (ClientId identifier)
      presented
  client <- either refuse pure outcome
  pure
    ( addHeader
        "no-store"
        (enrolmentOfClient (environmentIssuer environment) client)
    )

updateHandler
  :: (Serving m) => Environment m -> Text -> Maybe Text -> Value -> m Enrolled
updateHandler environment identifier header document = do
  presented <- either refuse pure (bearerOf header)
  case decodeRegistration document of
    Failure faults -> refuse (toOAuthError faults)
    Success request -> do
      outcome <-
        updateRegistration
          (environmentClients environment)
          (ClientId identifier)
          presented
          request
      client <- either refuse pure outcome
      pure
        ( addHeader
            "no-store"
            (enrolmentOfClient (environmentIssuer environment) client)
        )

forgetHandler
  :: (Serving m) => Environment m -> Text -> Maybe Text -> m NoContent
forgetHandler environment identifier header = do
  presented <- either refuse pure (bearerOf header)
  outcome <-
    forgetRegistration
      (environmentClients environment)
      (ClientId identifier)
      presented
  _ <- either refuse pure outcome
  pure NoContent

bearerOf :: Maybe Text -> Either OAuthError Text
bearerOf Nothing = Left (missingToken "no registration token")
bearerOf (Just raw) = case T.splitAt 7 raw of
  (prefix, value)
    | T.toLower prefix == "bearer " -> Right (T.strip value)
  _ -> Left (missingToken "the scheme is not supported")

missingToken :: Text -> OAuthError
missingToken detail = describe detail (oauthError InvalidToken)

enrolmentOf :: Issuer -> Maybe Registered -> RegistrationResponse
enrolmentOf _ Nothing = RegistrationResponse "" Nothing Nothing Nothing [] [] "none" Nothing
enrolmentOf issuer (Just registered) =
  (enrolmentOfClient issuer (registeredClient' registered))
    { registeredClientSecret = fmap reveal (registeredCredential registered)
    , registeredAccess = Just (registeredAccessToken registered)
    }

enrolmentOfClient :: Issuer -> Client -> RegistrationResponse
enrolmentOfClient (Issuer name) client =
  RegistrationResponse
    { registeredClientId = identifier
    , registeredClientSecret = Nothing
    , registeredAccess = Nothing
    , registeredManagementUri = Just (name <> "/register/" <> identifier)
    , registeredRedirectUris =
        [raw | RedirectUri raw <- map redirectValue (clientRedirects client)]
    , registeredGrantTypes = map grantTypeText (clientGrants client)
    , registeredAuthMethod = authMethodText (clientAuthMethod client)
    , registeredScope =
        if Scope.isEmpty (clientScopes client)
          then Nothing
          else Just (Scope.renderScopes (clientScopes client))
    }
 where
  ClientId identifier = clientIdentifier client
