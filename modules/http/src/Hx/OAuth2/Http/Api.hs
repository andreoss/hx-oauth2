module Hx.OAuth2.Http.Api
  ( Api
  , AuthorizeEndpoint
  , TokenEndpoint
  , IntrospectEndpoint
  , RevokeEndpoint
  , DeviceEndpoint
  , KeysEndpoint
  , MetadataEndpoint
  , Redirected
  , Issued'
  , Inspected
  , Withdrawn
  , Begun
  , Published
  , Described
  , api
  ) where

import Data.Proxy (Proxy (..))
import Data.Text (Text)
import Hx.OAuth2.Core.Request (Params)
import Data.Aeson (Value)
import Hx.OAuth2.Http.Form ()
import Hx.OAuth2.Http.Media (JwkSetJson)
import Hx.OAuth2.Http.Wire
  ( DeviceResponse
  , IntrospectionResponse
  , Metadata
  , TokenResponse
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

type Published =
  Headers '[Header "Cache-Control" Text] Value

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

type KeysEndpoint =
  "jwks" :> Verb 'GET 200 '[JwkSetJson] Published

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
    :<|> KeysEndpoint
    :<|> MetadataEndpoint

api :: Proxy Api
api = Proxy
