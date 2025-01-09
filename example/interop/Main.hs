module Main (main) where

import Data.Either (fromRight)
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Hx.OAuth2.Client.Endpoints (Endpoints (..), endpointsUnder)
import Hx.OAuth2.Client.Http (
  Failure,
  Session (..),
  exchangeCode,
  grantDirectly,
  introspectToken,
  newSession,
  renewToken,
  revokeToken,
 )
import Hx.OAuth2.Client.Request (
  AuthStyle (..),
  Registration (..),
  authorizationUrl,
 )
import Hx.OAuth2.Core.Scope qualified as Scope
import Hx.OAuth2.Core.Types (
  AuthorizationCode (..),
  ClientId (..),
  ClientSecret (..),
  CodeVerifier (..),
  RefreshToken (..),
  StateValue (..),
 )
import Hx.OAuth2.Http.Wire (IntrospectionResponse (..), TokenResponse (..))
import Network.HTTP.Client (
  Request (..),
  Response (..),
  defaultManagerSettings,
  httpLbs,
  newManager,
  parseRequest,
 )
import Network.HTTP.Types (statusCode)
import System.Environment (lookupEnv)
import System.Exit (exitFailure)
import System.IO (hPutStrLn, stderr)

verifier :: CodeVerifier
verifier = CodeVerifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

setting :: String -> Text -> IO Text
setting name fallback =
  T.pack . fromMaybe (T.unpack fallback) <$> lookupEnv name

registrationOf :: Text -> IO Registration
registrationOf style = do
  identifier <- setting "REFERENCE_CLIENT_ID" "web"
  secret <- setting "REFERENCE_CLIENT_SECRET" "s3cret"
  endpoint <- setting "REFERENCE_REDIRECT_URI" "https://client.example/cb"
  asked <- setting "REFERENCE_SCOPE" "read"
  pure
    Registration
      { registeredClient = ClientId identifier
      , registeredSecret = Just (ClientSecret secret)
      , registeredRedirect = Just endpoint
      , registeredScopes = fromRight Scope.empty (Scope.parseScopes asked)
      , registeredStyle = if style == "header" then InHeader else InBody
      , registeredResources = []
      }

main :: IO ()
main = do
  base <- setting "REFERENCE_BASE" "http://127.0.0.1:19096"
  authorizePath <- setting "REFERENCE_AUTHORIZE_PATH" "/authorize"
  tokenPath <- setting "REFERENCE_TOKEN_PATH" "/token"
  inspectPath <- lookupEnv "REFERENCE_INTROSPECT_PATH"
  revokePath <- lookupEnv "REFERENCE_REVOKE_PATH"
  style <- setting "REFERENCE_AUTH_STYLE" "body"
  registration <- registrationOf style
  manager <- newManager defaultManagerSettings
  let endpoints =
        (endpointsUnder base)
          { endpointAuthorization = base <> authorizePath
          , endpointToken = base <> tokenPath
          , endpointIntrospection = fmap ((base <>) . T.pack) inspectPath
          , endpointRevocation = fmap ((base <>) . T.pack) revokePath
          }
      session = newSession manager registration endpoints

  code <- authorizationCode registration session
  report "authorization code received"

  issued <- exchangeCode session code verifier
  token <- expect "exchange" issued
  report "token issued"

  case responseRefreshToken token of
    Nothing -> report "the server offered no renewal"
    Just renewal -> do
      renewed <- renewToken session (RefreshToken renewal)
      next <- expect "renewal" renewed
      if responseAccessToken next == responseAccessToken token
        then fail' "renewal" "the token was not replaced"
        else report "grant renewed"
      spent <- renewToken session (RefreshToken renewal)
      refuse "rotation" spent
      report "spent renewal refused"

  replayed <- exchangeCode session code verifier
  refuse "replay" replayed
  report "replayed code refused"

  direct <- grantDirectly session
  own <- expect "client credentials" direct
  report "client credentials granted"

  case endpointIntrospection (sessionEndpoints session) of
    Nothing -> report "the server offers no inspection"
    Just _ -> do
      seen <- introspectToken session (responseAccessToken own)
      answer <- expect "inspection" seen
      if introspectedActive answer
        then report "inspection says it is active"
        else fail' "inspection" "a fresh token was called inactive"

  case endpointRevocation (sessionEndpoints session) of
    Nothing -> report "the server offers no withdrawal"
    Just _ -> do
      withdrawn <- revokeToken session (responseAccessToken own)
      _ <- expect "withdrawal" withdrawn
      case endpointIntrospection (sessionEndpoints session) of
        Nothing -> report "token withdrawn"
        Just _ -> do
          after <- introspectToken session (responseAccessToken own)
          seen <- expect "inspection after withdrawal" after
          if introspectedActive seen
            then fail' "withdrawal" "a withdrawn token is still active"
            else report "withdrawn token is inactive"

  putStrLn "interop: every flow agreed"

authorizationCode :: Registration -> Session -> IO AuthorizationCode
authorizationCode registration session =
  case authorizationUrl
    registration
    (sessionEndpoints session)
    verifier
    (StateValue "xyz") of
    Left reason -> fail' "authorization" (T.unpack reason)
    Right target -> do
      request <- parseRequest (T.unpack target)
      response <- httpLbs request{redirectCount = 0} (sessionManager session)
      if statusCode (responseStatus response) `notElem` [302, 303]
        then
          fail' "authorization" ("status " <> show (statusCode (responseStatus response)))
        else case lookup "Location" (responseHeaders response) of
          Nothing -> fail' "authorization" "no redirection"
          Just location -> case parameter "code" (TE.decodeUtf8 location) of
            Nothing -> fail' "authorization" ("no code in " <> show location)
            Just code -> pure (AuthorizationCode code)

parameter :: Text -> Text -> Maybe Text
parameter name raw = lookup name [pairOf part | part <- T.splitOn "&" query]
 where
  query = T.drop 1 (T.dropWhile (/= '?') raw)
  pairOf part = case T.breakOn "=" part of
    (k, v) -> (k, T.drop 1 v)

expect :: String -> Either Failure a -> IO a
expect step = either (fail' step . show) pure

refuse :: String -> Either Failure a -> IO ()
refuse step = either (const (pure ())) (const (fail' step "it was accepted"))

report :: String -> IO ()
report step = putStrLn ("interop: " <> step)

fail' :: String -> String -> IO a
fail' step reason = do
  hPutStrLn stderr ("interop: " <> step <> " failed: " <> reason)
  exitFailure
