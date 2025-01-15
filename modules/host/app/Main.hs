module Main (main) where

import Data.ByteString.Lazy qualified as BL
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Hx.OAuth2.Core.Client (
  AuthMethod (..),
  Client (..),
  GrantType (..),
 )
import Hx.OAuth2.Core.Redirect (parseRedirect)
import Hx.OAuth2.Core.Request (Params, paramValue)
import Hx.OAuth2.Core.Scope qualified as Scope
import Hx.OAuth2.Core.Time (Seconds (..), defaultLifetimes)
import Hx.OAuth2.Core.Types (
  ClientId (..),
  ClientSecret (..),
  Issuer (..),
  UserCode (..),
 )
import Hx.OAuth2.Http.Api (Api)
import Hx.OAuth2.Http.Form ()
import Hx.OAuth2.Jose.Digest (hashSecret)
import Hx.OAuth2.Jose.Keys (keySetOf)
import Hx.OAuth2.Jose.Sign (generateSigningKey)
import Hx.OAuth2.Server.Audit (silent)
import Hx.OAuth2.Server.Consent (permissive)
import Hx.OAuth2.Server.Dpop (newReplayCache)
import Hx.OAuth2.Server.Health (healthy)
import Hx.OAuth2.Server.Http (Environment (..), handlers)
import Hx.OAuth2.Server.Limit (newFixedWindow)
import Hx.OAuth2.Server.Mint (signed)
import Hx.OAuth2.Server.Observe (uncounted)
import Hx.OAuth2.Server.Runtime (App, runApp)
import Hx.OAuth2.Server.Token (Vault (..))
import Hx.OAuth2.Store.Memory (
  newClientStore,
  newCodeStore,
  newDeviceStore,
  newRefreshStore,
  newRequestStore,
  newTokenStore,
 )
import Hx.OAuth2.Store.Ports (DeviceState (..), DeviceStore (..))
import Jose.Jwa (JwsAlg (..))
import Network.HTTP.Media ((//))
import Network.Wai.Handler.Warp (run)
import Servant (
  Accept (..),
  FormUrlEncoded,
  Get,
  MimeRender (..),
  Post,
  Proxy (..),
  ReqBody,
  ServerT,
  hoistServer,
  serve,
  (:<|>) (..),
  (:>),
 )
import System.Environment (lookupEnv)
import Text.Read (readMaybe)

data HTML

instance Accept HTML where
  contentType _ = "text" // "html"

instance MimeRender HTML Text where
  mimeRender _ = BL.fromStrict . TE.encodeUtf8

type Development =
  Api
    :<|> "device" :> Get '[HTML] Text
    :<|> "device"
      :> ReqBody '[FormUrlEncoded] Params
      :> Post '[HTML] Text

development :: Proxy Development
development = Proxy

routes :: Environment App -> ServerT Development App
routes environment =
  handlers environment :<|> pure entry :<|> decide environment

entry :: Text
entry =
  "<!doctype html><title>Device</title>"
    <> "<form method=\"post\">"
    <> "<label for=\"user_code\">user_code</label>"
    <> "<input id=\"user_code\" name=\"user_code\" autocomplete=\"off\">"
    <> "<button type=\"submit\" name=\"action\" value=\"approve\">approve</button>"
    <> "<button type=\"submit\" name=\"action\" value=\"deny\">refuse</button>"
    <> "</form>"

decide :: Environment App -> Params -> App Text
decide environment params =
  case paramValue "user_code" params of
    Nothing -> pure (answer "nothing was entered")
    Just code -> do
      settled <-
        decideDevice
          (environmentDevices environment)
          (UserCode code)
          (decision (paramValue "action" params))
      pure (answer (said settled))
 where
  decision = \case
    Just "deny" -> DeviceDenied
    _ -> DeviceApproved "alice"
  said settled
    | not settled = "that code is not waiting"
    | otherwise = case paramValue "action" params of
        Just "deny" -> "refused"
        _ -> "approved"
  answer said' =
    "<!doctype html><title>Device</title><p>" <> said' <> "</p>"

main :: IO ()
main = do
  port <- maybe 8080 (fromMaybe 8080 . readMaybe) <$> lookupEnv "OAUTH2_PORT"
  origin <- lookupEnv "OAUTH2_ISSUER"
  identifier <- fromMaybe "web" <$> lookupEnv "OAUTH2_CLIENT_ID"
  credential <- fromMaybe "s3cret" <$> lookupEnv "OAUTH2_CLIENT_SECRET"
  endpoint <-
    fromMaybe "https://client.example/cb" <$> lookupEnv "OAUTH2_REDIRECT_URI"
  let issuer =
        Issuer (T.pack (fromMaybe ("http://127.0.0.1:" <> show port) origin))
  environment <-
    seeded issuer (T.pack identifier) (T.pack credential) (T.pack endpoint)
  run
    port
    (serve development (hoistServer development runApp (routes environment)))

seeded :: Issuer -> T.Text -> T.Text -> T.Text -> IO (Environment App)
seeded issuer identifier credential endpoint = do
  let Issuer origin = issuer
  clients <- newClientStore [client, device]
  codes <- newCodeStore
  tokens <- newTokenStore
  refresh <- newRefreshStore
  devices <- newDeviceStore
  limiter <- newFixedWindow 120 (Seconds 60)
  key <- generateSigningKey 256 "development" RS256
  let keys = keySetOf [key]
  proofs <- newReplayCache (Seconds 300)
  pushed <- newRequestStore
  pure
    Environment
      { environmentClients = clients
      , environmentVault = Vault codes tokens refresh (signed key) issuer
      , environmentLifetimes = defaultLifetimes
      , environmentConsent = permissive (pure (Just "alice"))
      , environmentDevices = devices
      , environmentLimiter = limiter
      , environmentProofs = proofs
      , environmentPushed = pushed
      , environmentAudit = silent
      , environmentProbe = healthy
      , environmentMeter = uncounted
      , environmentKeys = keys
      , environmentIssuer = issuer
      , environmentVerification = origin <> "/device"
      , environmentScopes = Scope.fromList ["read", "write"]
      }
 where
  device =
    Client
      { clientIdentifier = ClientId "device"
      , clientSecretHash = Nothing
      , clientRedirects = []
      , clientGrants = [DeviceCodeGrantType, RefreshTokenGrantType]
      , clientScopes = Scope.fromList ["read", "write"]
      , clientAuthMethod = NoAuthentication
      , clientLifetimes = Nothing
      , clientKeys = []
      , clientSharedSecret = Nothing
      }
  client =
    Client
      { clientIdentifier = ClientId identifier
      , clientSecretHash = Just (hashSecret (ClientSecret credential))
      , clientRedirects = either (const []) pure (parseRedirect endpoint)
      , clientGrants =
          [ AuthorizationCodeGrantType
          , RefreshTokenGrantType
          , ClientCredentialsGrantType
          , DeviceCodeGrantType
          ]
      , clientScopes = Scope.fromList ["read", "write"]
      , clientAuthMethod = ClientSecretBasic
      , clientLifetimes = Nothing
      , clientKeys = []
      , clientSharedSecret = Nothing
      }
