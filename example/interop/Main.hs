module Main (main) where

import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Hx.OAuth2.Client.Endpoints (endpointsUnder)
import Hx.OAuth2.Client.Http (
  Failure,
  Session (..),
  exchangeCode,
  grantDirectly,
  newSession,
  renewToken,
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
import Hx.OAuth2.Http.Wire (TokenResponse (..))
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

registration :: Registration
registration =
  Registration
    { registeredClient = ClientId "web"
    , registeredSecret = Just (ClientSecret "s3cret")
    , registeredRedirect = Just "https://client.example/cb"
    , registeredScopes = Scope.fromList ["read"]
    , registeredStyle = InBody
    , registeredResources = []
    }

main :: IO ()
main = do
  base <-
    T.pack . fromMaybe "http://127.0.0.1:19096" <$> lookupEnv "REFERENCE_BASE"
  manager <- newManager defaultManagerSettings
  let session = newSession manager registration (endpointsUnder base)

  code <- authorizationCode session
  report "authorization code received"

  issued <- exchangeCode session code verifier
  token <- expect "exchange" issued
  report "token issued"

  replayed <- exchangeCode session code verifier
  refuse "replay" replayed
  report "replayed code refused"

  case responseRefreshToken token of
    Nothing -> report "the server offered no renewal"
    Just renewal -> do
      renewed <- renewToken session (RefreshToken renewal)
      next <- expect "renewal" renewed
      if responseAccessToken next == responseAccessToken token
        then fail' "renewal" "the token was not replaced"
        else report "grant renewed"

  direct <- grantDirectly session
  _ <- expect "client credentials" direct
  report "client credentials granted"

  putStrLn "interop: every flow agreed"

authorizationCode :: Session -> IO AuthorizationCode
authorizationCode session =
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
