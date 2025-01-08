module Hx.OAuth2.Core.Request (
  Params,
  fromPairs,
  paramValue,
  pairsOfParams,
  RequestError (..),
  Decoded,
  ResponseType (..),
  ChallengeMethod (..),
  AuthorizationRequest (..),
  AuthorizationCodeRequest (..),
  RefreshRequest (..),
  DirectRequest (..),
  DeviceRequest (..),
  ExchangeRequest (..),
  TokenType (..),
  DeviceAuthorizationRequest (..),
  TokenRequest (..),
  TokenHint (..),
  TokenPresentation (..),
  decodeAuthorizationRequest,
  decodeTokenRequest,
  decodeTokenPresentation,
  decodeDeviceAuthorization,
  deviceAuthorizationParams,
  presentationParams,
  RegistrationRequest (..),
  decodeRegistration,
  toOAuthError,
  authorizationParams,
  tokenParams,
) where

import Data.Aeson (Value (..))
import Data.Aeson.Key qualified as Key
import Data.Aeson.KeyMap qualified as KeyMap
import Data.Char (isAsciiLower, isAsciiUpper, isDigit)
import Data.Foldable qualified
import Data.List.NonEmpty (NonEmpty (..))
import Data.List.NonEmpty qualified as NE
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Text qualified as T
import Hx.OAuth2.Core.Detail (AuthorizationDetails, noDetails, parseDetails)
import Hx.OAuth2.Core.Error (
  ErrorCode (..),
  OAuthError (..),
  oauthError,
 )
import Hx.OAuth2.Core.Redirect (ValidRedirect, parseRedirect)
import Hx.OAuth2.Core.Scope (Scopes, empty, parseScopes)
import Hx.OAuth2.Core.Time (Seconds (..))
import Hx.OAuth2.Core.Types (
  AccessToken (..),
  Acr (..),
  Audience (..),
  AuthorizationCode (..),
  ClientId (..),
  CodeChallenge (..),
  CodeVerifier (..),
  DeviceCode (..),
  RedirectUri (..),
  RefreshToken (..),
  ResourceIndicator (..),
  StateValue (..),
 )
import Hx.OAuth2.Core.Validation (Validation (..), andThen, failure)

newtype Params = Params (Map Text [Text])
  deriving stock (Eq, Show)

data RequestError = RequestError
  { requestErrorCode :: ErrorCode
  , requestErrorParam :: Maybe Text
  , requestErrorDetail :: Text
  }
  deriving stock (Eq, Show)

type Decoded = Validation (NonEmpty RequestError)

data ResponseType = CodeResponse
  deriving stock (Eq, Show)

data ChallengeMethod = S256
  deriving stock (Eq, Show)

data AuthorizationRequest = AuthorizationRequest
  { requestedResponseType :: ResponseType
  , requestedClient :: ClientId
  , requestedRedirect :: Maybe ValidRedirect
  , requestedScope :: Scopes
  , requestedState :: Maybe StateValue
  , requestedChallenge :: CodeChallenge
  , requestedChallengeMethod :: ChallengeMethod
  , requestedResources :: [ResourceIndicator]
  , requestedDetails :: AuthorizationDetails
  , requestedAcrValues :: [Acr]
  , requestedMaxAge :: Maybe Seconds
  }
  deriving stock (Eq, Show)

data AuthorizationCodeRequest = AuthorizationCodeRequest
  { exchangedCode :: AuthorizationCode
  , exchangedRedirect :: Maybe RedirectUri
  , exchangedVerifier :: CodeVerifier
  , exchangedClient :: Maybe ClientId
  , exchangedResources :: [ResourceIndicator]
  }
  deriving stock (Show)

data RefreshRequest = RefreshRequest
  { renewedToken :: RefreshToken
  , renewedScope :: Maybe Scopes
  , renewedClient :: Maybe ClientId
  , renewedResources :: [ResourceIndicator]
  }
  deriving stock (Show)

data DirectRequest = DirectRequest
  { directScope :: Maybe Scopes
  , directResources :: [ResourceIndicator]
  }
  deriving stock (Show)

data TokenRequest
  = AuthorizationCodeGrant AuthorizationCodeRequest
  | RefreshGrant RefreshRequest
  | ClientCredentialsGrant DirectRequest
  | DeviceGrant DeviceRequest
  | ExchangeGrant ExchangeRequest
  deriving stock (Show)

data TokenType = AccessTokenType
  deriving stock (Eq, Show)

data ExchangeRequest = ExchangeRequest
  { exchangedSubjectToken :: AccessToken
  , exchangedActorToken :: Maybe AccessToken
  , exchangedAudience :: [Audience]
  , exchangedTargets :: [ResourceIndicator]
  , exchangedAskedScope :: Maybe Scopes
  }
  deriving stock (Show)

data DeviceRequest = DeviceRequest
  { polledCode :: DeviceCode
  , polledClient :: Maybe ClientId
  }
  deriving stock (Show)

data DeviceAuthorizationRequest = DeviceAuthorizationRequest
  { beganScope :: Maybe Scopes
  , beganResources :: [ResourceIndicator]
  }
  deriving stock (Show)

fromPairs :: [(Text, Text)] -> Params
fromPairs = Params . Map.fromListWith (flip (<>)) . map (fmap pure)

authorizationParams :: [Text]
authorizationParams =
  [ "response_type"
  , "client_id"
  , "redirect_uri"
  , "scope"
  , "state"
  , "code_challenge"
  , "code_challenge_method"
  , "resource"
  , "authorization_details"
  , "acr_values"
  , "max_age"
  ]

tokenParams :: [Text]
tokenParams =
  [ "grant_type"
  , "code"
  , "redirect_uri"
  , "code_verifier"
  , "client_id"
  , "client_secret"
  , "client_assertion"
  , "client_assertion_type"
  , "resource"
  , "refresh_token"
  , "scope"
  , "device_code"
  , "subject_token"
  , "subject_token_type"
  , "actor_token"
  , "actor_token_type"
  , "audience"
  , "requested_token_type"
  ]

invalid :: Text -> Text -> Decoded a
invalid name detail =
  failure (RequestError InvalidRequest (Just name) detail :| [])

refuse :: ErrorCode -> Text -> Text -> Decoded a
refuse code name detail =
  failure (RequestError code (Just name) detail :| [])

values :: Text -> Params -> [Text]
values name (Params m) = Map.findWithDefault [] name m

single :: Text -> Params -> Decoded (Maybe Text)
single name p = case values name p of
  [] -> pure Nothing
  [v] -> pure (Just v)
  _ -> invalid name "given more than once"

required :: Text -> Params -> Decoded Text
required name p = case values name p of
  [] -> invalid name "missing"
  [v] | not (T.null v) -> pure v
  [_] -> invalid name "empty"
  _ -> invalid name "given more than once"

known :: [Text] -> Params -> Decoded ()
known allowed (Params m) =
  case filter (`notElem` allowed) (Map.keys m) of
    [] -> pure ()
    extra -> invalid (T.intercalate "," extra) "not a parameter of this request"

decodeAuthorizationRequest :: Params -> Decoded AuthorizationRequest
decodeAuthorizationRequest p =
  AuthorizationRequest
    <$> (known authorizationParams p *> responseType)
    <*> client
    <*> redirect
    <*> scopes
    <*> state
    <*> challenge
    <*> challengeMethod
    <*> resources
    <*> details
    <*> acrValues
    <*> maxAge
 where
  responseType =
    required "response_type" p `andThen` \case
      "code" -> pure CodeResponse
      other ->
        refuse
          UnsupportedResponseType
          "response_type"
          ("unsupported: " <> other)
  client = ClientId <$> required "client_id" p
  redirect =
    single "redirect_uri" p `andThen` \case
      Nothing -> pure Nothing
      Just raw -> case parseRedirect raw of
        Left e -> refuse InvalidRequest "redirect_uri" (T.pack (show e))
        Right r -> pure (Just r)
  scopes =
    single "scope" p `andThen` \case
      Nothing -> pure empty
      Just raw -> case parseScopes raw of
        Left _ -> refuse InvalidScope "scope" "not a scope string"
        Right s -> pure s
  state = fmap StateValue <$> single "state" p
  challenge =
    required "code_challenge" p `andThen` \raw ->
      if isChallenge raw
        then pure (CodeChallenge raw)
        else invalid "code_challenge" "not a proof key challenge"
  challengeMethod =
    required "code_challenge_method" p `andThen` \case
      "S256" -> pure S256
      other -> invalid "code_challenge_method" ("unsupported: " <> other)
  resources = traverse indicator (values "resource" p)
  details =
    single "authorization_details" p `andThen` \case
      Nothing -> pure noDetails
      Just raw -> case parseDetails raw of
        Left _ ->
          refuse
            InvalidAuthorizationDetails
            "authorization_details"
            "not a document of details"
        Right value -> pure value
  acrValues =
    single "acr_values" p `andThen` \case
      Nothing -> pure []
      Just raw -> pure (map Acr (T.words raw))
  maxAge =
    single "max_age" p `andThen` \case
      Nothing -> pure Nothing
      Just raw -> case reads (T.unpack raw) of
        [(seconds, "")] | seconds >= 0 -> pure (Just (Seconds seconds))
        _ -> invalid "max_age" "not a number of seconds"

decodeTokenRequest :: Params -> Decoded TokenRequest
decodeTokenRequest p =
  known tokenParams p
    *> ( required "grant_type" p `andThen` \case
           "authorization_code" ->
             AuthorizationCodeGrant <$> authorizationCode
           "refresh_token" -> RefreshGrant <$> renewal
           "client_credentials" -> ClientCredentialsGrant <$> direct
           "urn:ietf:params:oauth:grant-type:device_code" ->
             DeviceGrant <$> polled
           "urn:ietf:params:oauth:grant-type:token-exchange" ->
             ExchangeGrant <$> traded
           other ->
             refuse UnsupportedGrantType "grant_type" ("unsupported: " <> other)
       )
 where
  authorizationCode =
    AuthorizationCodeRequest . AuthorizationCode
      <$> required "code" p
      <*> (fmap RedirectUri <$> single "redirect_uri" p)
      <*> verifier
      <*> (fmap ClientId <$> single "client_id" p)
      <*> traverse indicator (values "resource" p)
  traded =
    ExchangeRequest . AccessToken
      <$> required "subject_token" p
      <*> actorToken
      <*> pure (map Audience (values "audience" p))
      <*> traverse indicator (values "resource" p)
      <*> renewedScopes
      <* tokenTypeOf "subject_token_type" True
      <* tokenTypeOf "requested_token_type" False
      <* tokenTypeOf "actor_token_type" (not (null (values "actor_token" p)))
  actorToken = fmap AccessToken <$> single "actor_token" p
  tokenTypeOf name demanded =
    single name p `andThen` \case
      Nothing ->
        if demanded
          then invalid name "missing"
          else pure AccessTokenType
      Just "urn:ietf:params:oauth:token-type:access_token" ->
        pure AccessTokenType
      Just other ->
        refuse InvalidRequest name ("unsupported: " <> other)
  polled =
    DeviceRequest . DeviceCode
      <$> required "device_code" p
      <*> (fmap ClientId <$> single "client_id" p)
  direct =
    DirectRequest
      <$> renewedScopes
      <*> traverse indicator (values "resource" p)
  renewal =
    RefreshRequest . RefreshToken
      <$> required "refresh_token" p
      <*> renewedScopes
      <*> (fmap ClientId <$> single "client_id" p)
      <*> traverse indicator (values "resource" p)
  renewedScopes =
    single "scope" p `andThen` \case
      Nothing -> pure Nothing
      Just raw -> case parseScopes raw of
        Left _ -> refuse InvalidScope "scope" "not a scope string"
        Right s -> pure (Just s)
  verifier =
    required "code_verifier" p `andThen` \raw ->
      if isChallenge raw
        then pure (CodeVerifier raw)
        else invalid "code_verifier" "not a proof key verifier"

indicator :: Text -> Decoded ResourceIndicator
indicator raw
  | isResource raw = pure (ResourceIndicator raw)
  | otherwise = refuse InvalidTarget "resource" "not a resource indicator"

isResource :: Text -> Bool
isResource raw =
  not (T.null scheme)
    && T.isInfixOf ":" raw
    && not (T.any (== '#') raw)
    && T.all plain scheme
 where
  scheme = T.takeWhile (/= ':') raw
  plain c =
    isAsciiLower c
      || isAsciiUpper c
      || isDigit c
      || c `elem` ("+-." :: String)

isChallenge :: Text -> Bool
isChallenge t =
  T.length t >= 43
    && T.length t <= 128
    && T.length t `mod` 4 /= 1
    && T.all unreserved t
 where
  unreserved c =
    isAsciiUpper c
      || isAsciiLower c
      || isDigit c
      || c `elem` ("-._~" :: String)

toOAuthError :: NonEmpty RequestError -> OAuthError
toOAuthError errs =
  (oauthError (requestErrorCode first)){errorDescription = Just detail}
 where
  first = NE.head errs
  detail = T.intercalate "; " (map render (NE.toList errs))
  render e = maybe "" (<> ": ") (requestErrorParam e) <> requestErrorDetail e

paramValue :: Text -> Params -> Maybe Text
paramValue name p = case values name p of
  [v] -> Just v
  _ -> Nothing

data TokenHint
  = AccessTokenHint
  | RefreshTokenHint
  deriving stock (Eq, Show)

data TokenPresentation = TokenPresentation
  { presentedToken :: Text
  , presentedHint :: Maybe TokenHint
  }
  deriving stock (Eq, Show)

presentationParams :: [Text]
presentationParams =
  [ "token"
  , "token_type_hint"
  , "client_id"
  , "client_secret"
  , "client_assertion"
  , "client_assertion_type"
  ]

decodeTokenPresentation :: Params -> Decoded TokenPresentation
decodeTokenPresentation p =
  known presentationParams p
    *> (TokenPresentation <$> required "token" p <*> hint)
 where
  hint =
    single "token_type_hint" p `andThen` \case
      Nothing -> pure Nothing
      Just "access_token" -> pure (Just AccessTokenHint)
      Just "refresh_token" -> pure (Just RefreshTokenHint)
      Just other ->
        refuse
          UnsupportedTokenType
          "token_type_hint"
          ("unsupported: " <> other)

deviceAuthorizationParams :: [Text]
deviceAuthorizationParams =
  [ "scope"
  , "resource"
  , "client_id"
  , "client_secret"
  , "client_assertion"
  , "client_assertion_type"
  ]

decodeDeviceAuthorization :: Params -> Decoded DeviceAuthorizationRequest
decodeDeviceAuthorization p =
  known deviceAuthorizationParams p
    *> ( DeviceAuthorizationRequest
           <$> asked
           <*> traverse indicator (values "resource" p)
       )
 where
  asked =
    single "scope" p `andThen` \case
      Nothing -> pure Nothing
      Just raw -> case parseScopes raw of
        Left _ -> refuse InvalidScope "scope" "not a scope string"
        Right s -> pure (Just s)

data RegistrationRequest = RegistrationRequest
  { registeringRedirects :: [Text]
  , registeringGrants :: [Text]
  , registeringScope :: Scopes
  , registeringMethod :: Maybe Text
  , registeringName :: Maybe Text
  , registeringKeys :: [Value]
  }
  deriving stock (Eq, Show)

decodeRegistration :: Value -> Decoded RegistrationRequest
decodeRegistration document = case document of
  Object members ->
    RegistrationRequest
      <$> strings members "redirect_uris"
      <*> strings members "grant_types"
      <*> asked members
      <*> optionalString members "token_endpoint_auth_method"
      <*> optionalString members "client_name"
      <*> jwks members
  _ -> metadataFault "the document is not an object"
 where
  strings members name = case KeyMap.lookup (Key.fromText name) members of
    Nothing -> pure []
    Just (Array entries) ->
      traverse (one name) (Data.Foldable.toList entries)
    Just _ -> metadataFault (name <> " is not a list")
  one _ (String value) = pure value
  one name _ = metadataFault (name <> " holds something that is not a name")
  optionalString members name = case KeyMap.lookup (Key.fromText name) members of
    Nothing -> pure Nothing
    Just (String value) -> pure (Just value)
    Just _ -> metadataFault (name <> " is not a name")
  jwks members = case KeyMap.lookup "jwks" members of
    Nothing -> pure []
    Just (Object set) -> case KeyMap.lookup "keys" set of
      Just (Array entries) -> pure (Data.Foldable.toList entries)
      _ -> metadataFault "the key set holds no list of keys"
    Just _ -> metadataFault "jwks is not a key set"
  asked members = case KeyMap.lookup "scope" members of
    Nothing -> pure empty
    Just (String value) -> case parseScopes value of
      Left _ -> metadataFault "scope is not a scope string"
      Right s -> pure s
    Just _ -> metadataFault "scope is not a name"

metadataFault :: Text -> Decoded a
metadataFault detail =
  failure (RequestError InvalidClientMetadata Nothing detail :| [])

pairsOfParams :: Params -> [(Text, Text)]
pairsOfParams (Params m) = [(name, value) | (name, vs) <- Map.toAscList m, value <- vs]
