module Main (main) where

import Data.Maybe (fromMaybe)
import Data.Text qualified as T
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
import Network.Wai.Handler.Warp (run)
import Servant (
  FormUrlEncoded,
  JSON,
  NoContent (..),
  Proxy (..),
  ReqBody,
  ServerT,
  StdMethod (POST),
  Verb,
  hoistServer,
  serve,
  (:<|>) (..),
  (:>),
 )
import System.Environment (lookupEnv)
import Text.Read (readMaybe)

type Development =
  Api
    :<|> "device"
      :> "approve"
      :> ReqBody '[FormUrlEncoded] Params
      :> Verb 'POST 200 '[JSON] NoContent

development :: Proxy Development
development = Proxy

routes :: Environment App -> ServerT Development App
routes environment = handlers environment :<|> approve environment

approve :: Environment App -> Params -> App NoContent
approve environment params =
  case (paramValue "user_code" params, paramValue "action" params) of
    (Just code, action) -> do
      _ <-
        decideDevice
          (environmentDevices environment)
          (UserCode code)
          (decision action)
      pure NoContent
    _ -> pure NoContent
 where
  decision = \case
    Just "deny" -> DeviceDenied
    _ -> DeviceApproved "alice"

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
