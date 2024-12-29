module Hx.OAuth2.Client.Http
  ( Session (..)
  , Failure (..)
  , newSession
  , discover
  , exchangeCode
  , renewToken
  , grantDirectly
  , beginDevice
  , pollDevice
  , awaitDevice
  , introspectToken
  , revokeToken
  ) where

import Control.Concurrent (threadDelay)
import Control.Exception (SomeException, try)
import Data.Aeson (FromJSON, decode)
import qualified Data.ByteString.Lazy as BL
import Data.Text (Text)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Hx.OAuth2.Client.Endpoints (Endpoints (..), endpointsOf)
import Hx.OAuth2.Client.Request
  ( Registration (..)
  , credentialsHeader
  , deviceFields
  , devicePollFields
  , bodyCredentials
  , directFields
  , exchangeFields
  , renewalFields
  )
import Hx.OAuth2.Core.Types
  ( AuthorizationCode
  , CodeVerifier
  , DeviceCode (..)
  , RefreshToken
  )
import Hx.OAuth2.Http.Wire
  ( DeviceResponse (..)
  , ErrorResponse (..)
  , IntrospectionResponse
  , Metadata
  , TokenResponse
  )
import Network.HTTP.Client
  ( Manager
  , Request (..)
  , Response (..)
  , httpLbs
  , parseRequest
  , urlEncodedBody
  )
import Network.HTTP.Types (statusCode)

data Session = Session
  { sessionManager :: Manager
  , sessionRegistration :: Registration
  , sessionEndpoints :: Endpoints
  }

data Failure
  = Refused ErrorResponse
  | Unreadable Text
  | Unreachable Text
  deriving stock (Eq, Show)

newSession :: Manager -> Registration -> Endpoints -> Session
newSession = Session

discover :: Manager -> Text -> IO (Either Failure Endpoints)
discover manager base = do
  outcome <-
    fetch
      manager
      (T.unpack (base <> "/.well-known/oauth-authorization-server"))
  pure (fmap endpointsOf (outcome :: Either Failure Metadata))

exchangeCode
  :: Session
  -> AuthorizationCode
  -> CodeVerifier
  -> IO (Either Failure TokenResponse)
exchangeCode session code verifier =
  post session (endpointToken (sessionEndpoints session)) fields
 where
  fields = exchangeFields (sessionRegistration session) code verifier

renewToken :: Session -> RefreshToken -> IO (Either Failure TokenResponse)
renewToken session token =
  post session (endpointToken (sessionEndpoints session)) fields
 where
  fields = renewalFields (sessionRegistration session) token

grantDirectly :: Session -> IO (Either Failure TokenResponse)
grantDirectly session =
  post
    session
    (endpointToken (sessionEndpoints session))
    (directFields (sessionRegistration session))

beginDevice :: Session -> IO (Either Failure DeviceResponse)
beginDevice session = case endpointDevice (sessionEndpoints session) of
  Nothing -> pure (Left (Unreadable "the server runs no device grant"))
  Just endpoint ->
    post session endpoint (deviceFields (sessionRegistration session))

pollDevice :: Session -> DeviceCode -> IO (Either Failure TokenResponse)
pollDevice session code =
  post
    session
    (endpointToken (sessionEndpoints session))
    (devicePollFields (sessionRegistration session) code)

awaitDevice
  :: Session -> DeviceResponse -> Int -> IO (Either Failure TokenResponse)
awaitDevice session begun attempts = go attempts (deviceResponseInterval begun)
 where
  code = DeviceCode (deviceResponseCode begun)
  go left interval
    | left <= 0 = pure (Left (Unreadable "the end user did not decide"))
    | otherwise = do
        outcome <- pollDevice session code
        case outcome of
          Left (Refused answer) -> case responseError answer of
            "authorization_pending" -> do
              wait interval
              go (left - 1) interval
            "slow_down" -> do
              wait (interval + 5)
              go (left - 1) (interval + 5)
            _ -> pure (Left (Refused answer))
          other -> pure other
  wait seconds = threadDelay (seconds * 1000000)

introspectToken :: Session -> Text -> IO (Either Failure IntrospectionResponse)
introspectToken session token =
  case endpointIntrospection (sessionEndpoints session) of
    Nothing -> pure (Left (Unreadable "the server offers no inspection"))
    Just endpoint -> post session endpoint (("token", token) : credentials)
 where
  credentials = bodyCredentials (sessionRegistration session)

revokeToken :: Session -> Text -> IO (Either Failure ())
revokeToken session token =
  case endpointRevocation (sessionEndpoints session) of
    Nothing -> pure (Left (Unreadable "the server offers no withdrawal"))
    Just endpoint -> do
      answer <- send session endpoint (("token", token) : credentials)
      pure (fmap (const ()) answer)
 where
  credentials = bodyCredentials (sessionRegistration session)

post
  :: (FromJSON a) => Session -> Text -> [(Text, Text)] -> IO (Either Failure a)
post session endpoint fields = do
  answer <- send session endpoint fields
  pure (answer >>= readBody)

send
  :: Session -> Text -> [(Text, Text)] -> IO (Either Failure BL.ByteString)
send session endpoint fields = do
  built <- try (parseRequest (T.unpack endpoint))
  case built of
    Left failure -> pure (Left (Unreachable (shown failure)))
    Right request -> do
      let carried =
            urlEncodedBody
              [(TE.encodeUtf8 k, TE.encodeUtf8 v) | (k, v) <- fields]
              request
          headed = carried{requestHeaders = authorization <> requestHeaders carried}
      outcome <- try (httpLbs headed (sessionManager session))
      pure $ case outcome of
        Left failure -> Left (Unreachable (shown failure))
        Right response
          | statusCode (responseStatus response) < 300 ->
              Right (responseBody response)
          | otherwise -> Left (refusal (responseBody response))
 where
  authorization = case credentialsHeader (sessionRegistration session) of
    Nothing -> []
    Just value -> [("Authorization", TE.encodeUtf8 value)]
  shown :: SomeException -> Text
  shown = T.pack . show
  refusal body = case decode body of
    Just answer -> Refused answer
    Nothing -> Unreadable "the refusal does not decode"

readBody :: (FromJSON a) => BL.ByteString -> Either Failure a
readBody body = case decode body of
  Just value -> Right value
  Nothing -> Left (Unreadable "the answer does not decode")

fetch :: (FromJSON a) => Manager -> String -> IO (Either Failure a)
fetch manager target = do
  built <- try (parseRequest target)
  case built of
    Left failure -> pure (Left (Unreachable (shownOf failure)))
    Right request -> do
      outcome <- try (httpLbs request manager)
      pure $ case outcome of
        Left failure -> Left (Unreachable (shownOf failure))
        Right response -> readBody (responseBody response)
 where
  shownOf :: SomeException -> Text
  shownOf = T.pack . show
