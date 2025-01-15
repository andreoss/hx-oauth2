module Main (main) where

import Data.ByteString.Lazy qualified as BL
import Data.Either (fromRight)
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Hx.OAuth2.Client.Endpoints (Endpoints (..), endpointsUnder)
import Hx.OAuth2.Client.Http (
  Failure (..),
  Session (..),
  awaitDevice,
  beginDevice,
  exchangeCode,
  grantDirectly,
  introspectToken,
  newSession,
  pollDevice,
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
  DeviceCode (..),
  RefreshToken (..),
  StateValue (..),
 )
import Hx.OAuth2.Http.Wire (
  DeviceResponse (..),
  ErrorResponse (..),
  IntrospectionResponse (..),
  TokenResponse (..),
 )
import Network.HTTP.Client (
  Request (..),
  Response (..),
  defaultManagerSettings,
  httpLbs,
  newManager,
  parseRequest,
  urlEncodedBody,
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
  devicePath <- lookupEnv "REFERENCE_DEVICE_PATH"
  style <- setting "REFERENCE_AUTH_STYLE" "body"
  registration <- registrationOf style
  manager <- newManager defaultManagerSettings
  let endpoints =
        (endpointsUnder base)
          { endpointAuthorization = base <> authorizePath
          , endpointToken = base <> tokenPath
          , endpointIntrospection = fmap ((base <>) . T.pack) inspectPath
          , endpointRevocation = fmap ((base <>) . T.pack) revokePath
          , endpointDevice = fmap ((base <>) . T.pack) devicePath
          }
      session = newSession manager registration endpoints

  cookie <- lookupEnv "REFERENCE_SESSION_COOKIE"
  code <- authorizationCode registration session (fmap T.pack cookie)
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

  deviceLeg session (fmap T.pack cookie)

  putStrLn "interop: every flow agreed"

deviceLeg :: Session -> Maybe Text -> IO ()
deviceLeg session cookie = do
  page <- lookupEnv "REFERENCE_VERIFICATION_URI"
  case page of
    Nothing -> report "the run names no verification page"
    Just address -> do
      begun <- beginDevice session
      device <- expect "device" begun
      report "device grant begun"
      visit
        session
        (T.pack address)
        cookie
        (deviceResponseUserCode device)
        [("approve", "yes")]
      report "the user code was entered and approved"
      collected <- awaitDevice session device 5
      token <- expect "device collection" collected
      if T.null (responseAccessToken token)
        then fail' "device collection" "no access token"
        else report "device grant collected"
      refusalLeg session cookie (T.pack address)

refusalLeg :: Session -> Maybe Text -> Text -> IO ()
refusalLeg session cookie address = do
  refusal <- lookupEnv "REFERENCE_REFUSAL"
  case refusal >>= field . T.pack of
    Nothing -> report "the run names no way to refuse"
    Just decision -> do
      begun <- beginDevice session
      device <- expect "device refusal" begun
      visit session address cookie (deviceResponseUserCode device) [decision]
      answered <- pollDevice session (DeviceCode (deviceResponseCode device))
      case answered of
        Right _ -> fail' "device refusal" "a refused grant was issued"
        Left (Refused answer)
          | responseError answer == "access_denied" ->
              report "a refused device grant is refused as access_denied"
          | otherwise ->
              fail' "device refusal" ("it answered " <> T.unpack (responseError answer))
        Left other -> fail' "device refusal" (show other)

field :: Text -> Maybe (Text, Text)
field raw = case T.breakOn "=" raw of
  (name, rest)
    | T.null rest -> Nothing
    | otherwise -> Just (name, T.drop 1 rest)

visit :: Session -> Text -> Maybe Text -> Text -> [(Text, Text)] -> IO ()
visit session address cookie code decision = do
  first <- submit session address cookie (("user_code", code) : decision)
  case hidden "request_token" first of
    Nothing -> pure ()
    Just token -> do
      _ <-
        submit
          session
          address
          cookie
          ([("user_code", code), ("request_token", token)] <> decision)
      pure ()

submit :: Session -> Text -> Maybe Text -> [(Text, Text)] -> IO Text
submit session address cookie fields = do
  request <- parseRequest (T.unpack address)
  let carried = case cookie of
        Nothing -> []
        Just raw -> [("Cookie", TE.encodeUtf8 raw)]
      form =
        [(TE.encodeUtf8 name, TE.encodeUtf8 value) | (name, value) <- fields]
      sent =
        (urlEncodedBody form request)
          { requestHeaders = requestHeaders request <> carried
          }
  response <- httpLbs sent (sessionManager session)
  pure (TE.decodeUtf8 (BL.toStrict (responseBody response)))

hidden :: Text -> Text -> Maybe Text
hidden name body = case T.breakOn marker body of
  (_, rest)
    | T.null rest -> Nothing
    | otherwise -> Just (T.takeWhile (/= '"') (T.drop (T.length marker) rest))
 where
  marker = "name=\"" <> name <> "\" value=\""

authorizationCode
  :: Registration -> Session -> Maybe Text -> IO AuthorizationCode
authorizationCode registration session cookie =
  case authorizationUrl
    registration
    (sessionEndpoints session)
    verifier
    (StateValue "xyz") of
    Left reason -> fail' "authorization" (T.unpack reason)
    Right target -> do
      request <- parseRequest (T.unpack target)
      let carried = case cookie of
            Nothing -> []
            Just raw -> [("Cookie", TE.encodeUtf8 raw)]
      response <-
        httpLbs
          request
            { redirectCount = 0
            , requestHeaders = requestHeaders request <> carried
            }
          (sessionManager session)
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
