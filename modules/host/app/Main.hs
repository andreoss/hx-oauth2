module Main (main) where

import Data.Maybe (fromMaybe)
import qualified Data.Text as T
import Hx.OAuth2.Core.Client
  ( AuthMethod (..)
  , Client (..)
  , GrantType (..)
  )
import Hx.OAuth2.Core.Redirect (parseRedirect)
import qualified Hx.OAuth2.Core.Scope as Scope
import Hx.OAuth2.Core.Time (defaultLifetimes)
import Hx.OAuth2.Core.Types (ClientId (..), ClientSecret (..))
import Hx.OAuth2.Jose.Digest (hashSecret)
import Hx.OAuth2.Server.Http (Environment (..))
import Hx.OAuth2.Server.Token (Vault (..))
import Hx.OAuth2.Server.Runtime (App, application)
import Hx.OAuth2.Store.Memory
  ( newClientStore
  , newCodeStore
  , newRefreshStore
  , newTokenStore
  )
import Network.Wai.Handler.Warp (run)
import System.Environment (lookupEnv)

main :: IO ()
main = do
  port <- maybe 8080 read <$> lookupEnv "OAUTH2_PORT"
  identifier <- fromMaybe "web" <$> lookupEnv "OAUTH2_CLIENT_ID"
  credential <- fromMaybe "s3cret" <$> lookupEnv "OAUTH2_CLIENT_SECRET"
  endpoint <-
    fromMaybe "https://client.example/cb" <$> lookupEnv "OAUTH2_REDIRECT_URI"
  environment <- seeded (T.pack identifier) (T.pack credential) (T.pack endpoint)
  run port (application environment)

seeded :: T.Text -> T.Text -> T.Text -> IO (Environment App)
seeded identifier credential endpoint = do
  clients <- newClientStore [client]
  codes <- newCodeStore
  tokens <- newTokenStore
  refresh <- newRefreshStore
  pure
    Environment
      { environmentClients = clients
      , environmentVault = Vault codes tokens refresh
      , environmentLifetimes = defaultLifetimes
      , environmentSubject = pure (Just "alice")
      }
 where
  client =
    Client
      { clientIdentifier = ClientId identifier
      , clientSecretHash = Just (hashSecret (ClientSecret credential))
      , clientRedirects = either (const []) pure (parseRedirect endpoint)
      , clientGrants = [AuthorizationCodeGrantType]
      , clientScopes = Scope.fromList ["read", "write"]
      , clientAuthMethod = ClientSecretBasic
      }
