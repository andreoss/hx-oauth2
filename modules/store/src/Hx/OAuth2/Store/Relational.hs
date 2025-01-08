module Hx.OAuth2.Store.Relational (
  Schema (..),
  openSchema,
  closeSchema,
  migrate,
  schemaVersion,
  sweep,
  relationalClientStore,
  relationalCodeStore,
  relationalTokenStore,
  relationalRefreshStore,
) where

import Control.Monad (forM_)
import Control.Monad.IO.Class (MonadIO (..))
import Data.Aeson (Value, decodeStrict, encode)
import Data.ByteString (ByteString)
import Data.ByteString.Lazy qualified as BL
import Data.Maybe (listToMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Database.SQLite.Simple (
  Connection,
  Only (..),
  close,
  execute,
  execute_,
  open,
  query,
  query_,
  withExclusiveTransaction,
  (:.) (..),
 )
import Database.SQLite.Simple qualified as Sql
import Hx.OAuth2.Core.Client (
  Client (..),
  SecretHash (..),
  authMethodFromText,
  authMethodText,
  grantTypeFromText,
  grantTypeText,
 )
import Hx.OAuth2.Core.Detail (parseDetails, renderDetails)
import Hx.OAuth2.Core.Redirect (ValidRedirect, parseRedirect, redirectValue)
import Hx.OAuth2.Core.Scope qualified as Scope
import Hx.OAuth2.Core.Time (Instant (..), hasExpired)
import Hx.OAuth2.Core.Types (
  Acr (..),
  ClientId (..),
  ClientSecret (..),
  CodeChallenge (..),
  FamilyId (..),
  Fingerprint (..),
  RedirectUri (..),
  ResourceIndicator (..),
  Subject (..),
 )
import Hx.OAuth2.Store.Ports

newtype Schema = Schema {schemaConnection :: Connection}

migrations :: [(Int, [Text])]
migrations =
  [
    ( 1
    ,
      [ "CREATE TABLE clients (id TEXT PRIMARY KEY, secret BLOB, \
        \redirects TEXT NOT NULL, grants TEXT NOT NULL, scopes TEXT NOT NULL, \
        \method TEXT NOT NULL, registration BLOB, \
        \keys TEXT NOT NULL DEFAULT '[]', shared_secret TEXT)"
      , "CREATE TABLE codes (digest BLOB PRIMARY KEY, client TEXT NOT NULL, \
        \subject TEXT NOT NULL, redirect TEXT, scope TEXT NOT NULL, \
        \challenge TEXT NOT NULL, resources TEXT NOT NULL, expiry REAL NOT NULL)"
      , "CREATE TABLE spent_codes (digest BLOB PRIMARY KEY)"
      , "CREATE TABLE code_tokens (code BLOB NOT NULL, digest BLOB NOT NULL)"
      , "CREATE TABLE tokens (digest BLOB PRIMARY KEY, client TEXT NOT NULL, \
        \actor TEXT, subject TEXT, scope TEXT NOT NULL, resources TEXT NOT NULL, \
        \confirmation TEXT, expiry REAL NOT NULL)"
      , "CREATE TABLE refresh (digest BLOB PRIMARY KEY, client TEXT NOT NULL, \
        \subject TEXT NOT NULL, scope TEXT NOT NULL, resources TEXT NOT NULL, \
        \family TEXT NOT NULL, expiry REAL NOT NULL)"
      , "CREATE TABLE spent_refresh (digest BLOB PRIMARY KEY, family TEXT NOT NULL)"
      , "CREATE TABLE family_tokens (family TEXT NOT NULL, digest BLOB NOT NULL)"
      ]
    )
  ,
    ( 2
    ,
      [ "ALTER TABLE codes ADD COLUMN details TEXT NOT NULL DEFAULT '[]'"
      , "ALTER TABLE tokens ADD COLUMN details TEXT NOT NULL DEFAULT '[]'"
      ]
    )
  ,
    ( 3
    ,
      [ "ALTER TABLE codes ADD COLUMN context TEXT"
      , "ALTER TABLE codes ADD COLUMN authenticated REAL"
      , "ALTER TABLE tokens ADD COLUMN context TEXT"
      , "ALTER TABLE tokens ADD COLUMN authenticated REAL"
      ]
    )
  ]

openSchema :: String -> IO Schema
openSchema place = do
  connection <- open place
  execute_ connection "PRAGMA foreign_keys = ON"
  execute_
    connection
    "CREATE TABLE IF NOT EXISTS migrations (version INTEGER PRIMARY KEY)"
  pure (Schema connection)

closeSchema :: Schema -> IO ()
closeSchema = close . schemaConnection

migrate :: Schema -> IO Int
migrate schema = do
  applied <- schemaVersion schema
  forM_ [step | step@(version, _) <- migrations, version > applied] $
    \(version, statements) ->
      withExclusiveTransaction (schemaConnection schema) $ do
        forM_ statements $ execute_ (schemaConnection schema) . fromString'
        execute
          (schemaConnection schema)
          "INSERT INTO migrations (version) VALUES (?)"
          (Only version)
  schemaVersion schema

schemaVersion :: Schema -> IO Int
schemaVersion schema = do
  rows <-
    query_
      (schemaConnection schema)
      "SELECT COALESCE(MAX(version), 0) FROM migrations"
  pure (maybe 0 fromOnly (listToMaybe rows))

sweep :: Schema -> Instant -> IO ()
sweep schema (Instant current) =
  withExclusiveTransaction (schemaConnection schema) $ do
    forM_ ["codes", "tokens", "refresh"] $ \table ->
      execute
        (schemaConnection schema)
        (fromString' ("DELETE FROM " <> table <> " WHERE expiry < ?"))
        (Only (realToFrac current :: Double))

relationalClientStore :: (MonadIO m) => Schema -> ClientStore m
relationalClientStore schema =
  ClientStore
    { findClient = \(ClientId identifier) ->
        liftIO $ do
          rows <-
            query
              connection
              "SELECT id, secret, redirects, grants, scopes, method, \
              \keys, shared_secret \
              \FROM clients WHERE id = ?"
              (Only identifier)
          pure (listToMaybe rows >>= clientOf)
    , saveClient = \client (Fingerprint digest) ->
        liftIO $
          execute
            connection
            "INSERT OR REPLACE INTO clients \
            \(id, secret, redirects, grants, scopes, method, registration, \
            \keys, shared_secret) \
            \VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
            ( ( named (clientIdentifier client)
              , fmap bytesOf (clientSecretHash client)
              , joined [raw | RedirectUri raw <- map redirectValue (clientRedirects client)]
              , joined (map grantTypeText (clientGrants client))
              , Scope.renderScopes (clientScopes client)
              )
                :. ( authMethodText (clientAuthMethod client)
                   , digest
                   , encodeKeys (clientKeys client)
                   , fmap sharedOf (clientSharedSecret client)
                   )
            )
    , forgetClient = \(ClientId identifier) ->
        liftIO (execute connection "DELETE FROM clients WHERE id = ?" (Only identifier))
    , registrationDigest = \(ClientId identifier) ->
        liftIO $ do
          rows <-
            query
              connection
              "SELECT registration FROM clients WHERE id = ?"
              (Only identifier)
          pure (fmap Fingerprint (listToMaybe rows >>= fromOnly))
    }
 where
  connection = schemaConnection schema
  bytesOf (SecretHash raw) = raw
  named (ClientId identifier) = identifier
  sharedOf (ClientSecret raw) = raw
  encodeKeys = TE.decodeUtf8 . BL.toStrict . encode

relationalCodeStore :: (MonadIO m) => Schema -> CodeStore m
relationalCodeStore schema =
  CodeStore
    { saveCode = \(Fingerprint digest) held ->
        liftIO $
          execute
            connection
            "INSERT OR REPLACE INTO codes \
            \(digest, client, subject, redirect, scope, challenge, resources, \
            \details, context, authenticated, expiry) \
            \VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            ( ( digest
              , named (codeClient held)
              , subjectOf (codeSubject held)
              , fmap (\(RedirectUri raw) -> raw) (codeRedirect held)
              , Scope.renderScopes (codeScope held)
              )
                :. ( challengeOf' (codeChallenge held)
                   , joined [raw | ResourceIndicator raw <- codeResources held]
                   , renderDetails (codeDetails held)
                   , fmap contextOf (codeContext held)
                   , fmap secondsOf (codeAuthenticatedAt held)
                   , secondsOf (codeExpiry held)
                   )
            )
    , consumeCode = \(Fingerprint digest) current ->
        liftIO . withExclusiveTransaction connection $ do
          rows <-
            query
              connection
              "SELECT client, subject, redirect, scope, challenge, resources, \
              \details, context, authenticated, expiry \
              \FROM codes WHERE digest = ?"
              (Only digest)
          case rows >>= maybe [] pure . storedCodeOf of
            held : _ -> do
              execute connection "DELETE FROM codes WHERE digest = ?" (Only digest)
              if hasExpired (codeExpiry held) current
                then pure CodeExpired
                else do
                  execute
                    connection
                    "INSERT OR REPLACE INTO spent_codes (digest) VALUES (?)"
                    (Only digest)
                  pure (CodeFresh held)
            [] -> do
              spent <-
                query
                  connection
                  "SELECT COUNT(*) FROM spent_codes WHERE digest = ?"
                  (Only digest)
              issued <-
                query
                  connection
                  "SELECT digest FROM code_tokens WHERE code = ?"
                  (Only digest)
              pure $ case spent of
                Only (count :: Int) : _
                  | count > 0 ->
                      CodeReplayed [Fingerprint one | Only one <- issued]
                _ -> CodeUnknown
    , recordIssued = \(Fingerprint code) (Fingerprint token) ->
        liftIO $
          execute
            connection
            "INSERT INTO code_tokens (code, digest) VALUES (?, ?)"
            (code, token)
    }
 where
  connection = schemaConnection schema
  named (ClientId identifier) = identifier
  challengeOf' (CodeChallenge raw) = raw

relationalTokenStore :: (MonadIO m) => Schema -> TokenStore m
relationalTokenStore schema =
  TokenStore
    { saveToken = \(Fingerprint digest) held ->
        liftIO $
          execute
            connection
            "INSERT OR REPLACE INTO tokens \
            \(digest, client, actor, subject, scope, resources, details, \
            \confirmation, context, authenticated, expiry) \
            \VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            ( ( digest
              , named (tokenClient held)
              , fmap named (tokenActor held)
              , fmap subjectOf (tokenSubject held)
              , Scope.renderScopes (tokenScope held)
              )
                :. ( joined [raw | ResourceIndicator raw <- tokenResources held]
                   , renderDetails (tokenDetails held)
                   , tokenConfirmation held
                   , fmap contextOf (tokenContext held)
                   , fmap secondsOf (tokenAuthenticatedAt held)
                   , secondsOf (tokenExpiry held)
                   )
            )
    , findToken = \(Fingerprint digest) current ->
        liftIO $ do
          rows <-
            query
              connection
              "SELECT client, actor, subject, scope, resources, details, \
              \confirmation, context, authenticated, expiry \
              \FROM tokens WHERE digest = ?"
              (Only digest)
          pure $ case rows >>= maybe [] pure . storedTokenOf of
            held : _ | not (hasExpired (tokenExpiry held) current) -> Just held
            _ -> Nothing
    , deleteToken = \(Fingerprint digest) ->
        liftIO (execute connection "DELETE FROM tokens WHERE digest = ?" (Only digest))
    }
 where
  connection = schemaConnection schema
  named (ClientId identifier) = identifier

relationalRefreshStore :: (MonadIO m) => Schema -> RefreshStore m
relationalRefreshStore schema =
  RefreshStore
    { saveRefresh = \(Fingerprint digest) held ->
        liftIO $
          execute
            connection
            "INSERT OR REPLACE INTO refresh \
            \(digest, client, subject, scope, resources, family, expiry) \
            \VALUES (?, ?, ?, ?, ?, ?, ?)"
            ( digest
            , named (refreshClient held)
            , subjectOf (refreshSubject held)
            , Scope.renderScopes (refreshScope held)
            , joined [raw | ResourceIndicator raw <- refreshResources held]
            , lineageOf (refreshFamily held)
            , secondsOf (refreshExpiry held)
            )
    , findRefresh = \(Fingerprint digest) current ->
        liftIO $ do
          rows <- selectRefresh connection digest
          pure $ case rows of
            held : _ | not (hasExpired (refreshExpiry held) current) -> Just held
            _ -> Nothing
    , consumeRefresh = \(Fingerprint digest) current ->
        liftIO . withExclusiveTransaction connection $ do
          rows <- selectRefresh connection digest
          case rows of
            held : _ -> do
              execute connection "DELETE FROM refresh WHERE digest = ?" (Only digest)
              execute
                connection
                "INSERT OR REPLACE INTO spent_refresh (digest, family) VALUES (?, ?)"
                (digest, lineageOf (refreshFamily held))
              pure $
                if hasExpired (refreshExpiry held) current
                  then RefreshExpired
                  else RefreshFresh held
            [] -> do
              spent <-
                query
                  connection
                  "SELECT family FROM spent_refresh WHERE digest = ?"
                  (Only digest)
              pure $ case spent of
                Only family : _ -> RefreshReplayed (FamilyId family)
                [] -> RefreshUnknown
    , attachAccess = \(FamilyId family) (Fingerprint digest) ->
        liftIO $
          execute
            connection
            "INSERT INTO family_tokens (family, digest) VALUES (?, ?)"
            (family, digest)
    , revokeFamily = \(FamilyId family) ->
        liftIO . withExclusiveTransaction connection $ do
          rows <-
            query
              connection
              "SELECT digest FROM family_tokens WHERE family = ?"
              (Only family)
          execute connection "DELETE FROM refresh WHERE family = ?" (Only family)
          execute
            connection
            "DELETE FROM spent_refresh WHERE family = ?"
            (Only family)
          execute connection "DELETE FROM family_tokens WHERE family = ?" (Only family)
          pure [Fingerprint digest | Only digest <- rows]
    }
 where
  connection = schemaConnection schema
  named (ClientId identifier) = identifier
  lineageOf (FamilyId family) = family

selectRefresh :: Connection -> ByteString -> IO [StoredRefresh]
selectRefresh connection digest = do
  rows <-
    query
      connection
      "SELECT client, subject, scope, resources, family, expiry \
      \FROM refresh WHERE digest = ?"
      (Only digest)
  pure (rows >>= maybe [] pure . storedRefreshOf)

clientOf
  :: (Text, Maybe ByteString, Text, Text, Text, Text, Text, Maybe Text)
  -> Maybe Client
clientOf (identifier, secret, redirects, grants, scopes, method, keys, shared) = do
  endpoints <- traverse endpointOf (split' redirects)
  allowed <- traverse grantTypeFromText (split' grants)
  chosen <- authMethodFromText method
  parsed <- either (const Nothing) Just (Scope.parseScopes (orSpace scopes))
  held <- decodeKeys keys
  pure
    Client
      { clientIdentifier = ClientId identifier
      , clientSecretHash = fmap SecretHash secret
      , clientRedirects = endpoints
      , clientGrants = allowed
      , clientScopes = if T.null scopes then Scope.empty else parsed
      , clientAuthMethod = chosen
      , clientLifetimes = Nothing
      , clientKeys = held
      , clientSharedSecret = fmap ClientSecret shared
      }
 where
  orSpace value = if T.null value then "x" else value

decodeKeys :: Text -> Maybe [Value]
decodeKeys = decodeStrict . TE.encodeUtf8

storedCodeOf
  :: (Text, Text, Maybe Text, Text)
    :. (Text, Text, Text, Maybe Text, Maybe Double, Double)
  -> Maybe StoredCode
storedCodeOf
  ( (client, subject, redirect, scope)
      :. (challenge, resources, details, context, authenticated, expiry)
    ) = do
    parsed <- either (const Nothing) Just (Scope.parseScopes scope)
    held <- either (const Nothing) Just (parseDetails details)
    pure
      StoredCode
        { codeClient = ClientId client
        , codeSubject = Subject subject
        , codeRedirect = fmap RedirectUri redirect
        , codeScope = parsed
        , codeChallenge = CodeChallenge challenge
        , codeResources = map ResourceIndicator (split' resources)
        , codeDetails = held
        , codeContext = fmap Acr context
        , codeAuthenticatedAt = fmap (Instant . realToFrac) authenticated
        , codeExpiry = Instant (realToFrac expiry)
        }

storedTokenOf
  :: (Text, Maybe Text, Maybe Text, Text)
    :. (Text, Text, Maybe Text, Maybe Text, Maybe Double, Double)
  -> Maybe StoredToken
storedTokenOf
  ( (client, actor, subject, scope)
      :. (resources, details, confirmation, context, authenticated, expiry)
    ) = do
    parsed <- either (const Nothing) Just (Scope.parseScopes scope)
    held <- either (const Nothing) Just (parseDetails details)
    pure
      StoredToken
        { tokenClient = ClientId client
        , tokenActor = fmap ClientId actor
        , tokenSubject = fmap Subject subject
        , tokenScope = parsed
        , tokenResources = map ResourceIndicator (split' resources)
        , tokenDetails = held
        , tokenConfirmation = confirmation
        , tokenContext = fmap Acr context
        , tokenAuthenticatedAt = fmap (Instant . realToFrac) authenticated
        , tokenExpiry = Instant (realToFrac expiry)
        }

storedRefreshOf
  :: (Text, Text, Text, Text, Text, Double) -> Maybe StoredRefresh
storedRefreshOf (client, subject, scope, resources, family, expiry) = do
  parsed <- either (const Nothing) Just (Scope.parseScopes scope)
  pure
    StoredRefresh
      { refreshClient = ClientId client
      , refreshSubject = Subject subject
      , refreshScope = parsed
      , refreshResources = map ResourceIndicator (split' resources)
      , refreshFamily = FamilyId family
      , refreshExpiry = Instant (realToFrac expiry)
      }

endpointOf :: Text -> Maybe ValidRedirect
endpointOf = either (const Nothing) Just . parseRedirect

split' :: Text -> [Text]
split' value = filter (not . T.null) (T.splitOn " " value)

joined :: [Text] -> Text
joined = T.intercalate " "

secondsOf :: Instant -> Double
secondsOf (Instant t) = realToFrac t

fromString' :: Text -> Sql.Query
fromString' = Sql.Query

contextOf :: Acr -> Text
contextOf (Acr value) = value

subjectOf :: Subject -> Text
subjectOf (Subject name) = name
