module Hx.OAuth2.Http.Api (
  Api,
  AuthorizeEndpoint,
  TokenEndpoint,
  IntrospectEndpoint,
  RevokeEndpoint,
  DeviceEndpoint,
  PushedEndpoint,
  RegisterEndpoint,
  RegistrationEndpoint,
  UpdateEndpoint,
  ForgetEndpoint,
  KeysEndpoint,
  HealthEndpoint,
  ResourceEndpoint,
  MetadataEndpoint,
  Redirected,
  Issued',
  Inspected,
  Withdrawn,
  Begun,
  Published,
  Enrolled,
  Accepted,
  Described,
  Guarded,
  api,
) where

import Data.Aeson (Value)
import Data.Proxy (Proxy (..))
import Data.Text (Text)
import Hx.OAuth2.Core.Request (Params)
import Hx.OAuth2.Http.Form ()
import Hx.OAuth2.Http.Media (JwkSetJson)
import Hx.OAuth2.Http.Wire (
  DeviceResponse,
  HealthResponse,
  IntrospectionResponse,
  Metadata,
  PushedResponse,
  RegistrationResponse,
  ResourceMetadata,
  TokenResponse,
 )
import Servant.API

type Redirected =
  Headers
    '[ Header "Location" Text
     , Header "Cache-Control" Text
     , Header "Pragma" Text
     ]
    Text

type Issued' =
  Headers
    '[ Header "Cache-Control" Text
     , Header "Pragma" Text
     ]
    TokenResponse

type Inspected =
  Headers
    '[ Header "Cache-Control" Text
     , Header "Pragma" Text
     ]
    IntrospectionResponse

type Withdrawn =
  Headers '[Header "Cache-Control" Text] NoContent

type Begun =
  Headers
    '[ Header "Cache-Control" Text
     , Header "Pragma" Text
     ]
    DeviceResponse

type Accepted =
  Headers '[Header "Cache-Control" Text] PushedResponse

type Enrolled =
  Headers '[Header "Cache-Control" Text] RegistrationResponse

type Published =
  Headers '[Header "Cache-Control" Text] Value

type Guarded =
  Headers '[Header "Cache-Control" Text] ResourceMetadata

type Described =
  Headers '[Header "Cache-Control" Text] Metadata

type AuthorizeEndpoint =
  "authorize"
    :> QueryString
    :> Verb 'GET 302 '[PlainText] Redirected

type TokenEndpoint =
  "token"
    :> Header "Authorization" Text
    :> Header "DPoP" Text
    :> ReqBody '[FormUrlEncoded] Params
    :> Verb 'POST 200 '[JSON] Issued'

type IntrospectEndpoint =
  "introspect"
    :> Header "Authorization" Text
    :> ReqBody '[FormUrlEncoded] Params
    :> Verb 'POST 200 '[JSON] Inspected

type RevokeEndpoint =
  "revoke"
    :> Header "Authorization" Text
    :> ReqBody '[FormUrlEncoded] Params
    :> Verb 'POST 200 '[JSON] Withdrawn

type DeviceEndpoint =
  "device_authorization"
    :> Header "Authorization" Text
    :> ReqBody '[FormUrlEncoded] Params
    :> Verb 'POST 200 '[JSON] Begun

type PushedEndpoint =
  "par"
    :> Header "Authorization" Text
    :> ReqBody '[FormUrlEncoded] Params
    :> Verb 'POST 201 '[JSON] Accepted

type RegisterEndpoint =
  "register"
    :> ReqBody '[JSON] Value
    :> Verb 'POST 201 '[JSON] Enrolled

type RegistrationEndpoint =
  "register"
    :> Capture "client_id" Text
    :> Header "Authorization" Text
    :> Verb 'GET 200 '[JSON] Enrolled

type UpdateEndpoint =
  "register"
    :> Capture "client_id" Text
    :> Header "Authorization" Text
    :> ReqBody '[JSON] Value
    :> Verb 'PUT 200 '[JSON] Enrolled

type ForgetEndpoint =
  "register"
    :> Capture "client_id" Text
    :> Header "Authorization" Text
    :> Verb 'DELETE 204 '[JSON] NoContent

type KeysEndpoint =
  "jwks" :> Verb 'GET 200 '[JwkSetJson] Published

type ResourceEndpoint =
  ".well-known"
    :> "oauth-protected-resource"
    :> Verb 'GET 200 '[JSON] Guarded

type HealthEndpoint =
  "health" :> Verb 'GET 200 '[JSON] HealthResponse

type MetadataEndpoint =
  ".well-known"
    :> "oauth-authorization-server"
    :> Verb 'GET 200 '[JSON] Described

type Api =
  AuthorizeEndpoint
    :<|> TokenEndpoint
    :<|> IntrospectEndpoint
    :<|> RevokeEndpoint
    :<|> DeviceEndpoint
    :<|> PushedEndpoint
    :<|> RegisterEndpoint
    :<|> RegistrationEndpoint
    :<|> UpdateEndpoint
    :<|> ForgetEndpoint
    :<|> KeysEndpoint
    :<|> HealthEndpoint
    :<|> ResourceEndpoint
    :<|> MetadataEndpoint

api :: Proxy Api
api = Proxy
