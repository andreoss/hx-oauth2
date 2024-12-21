module Hx.OAuth2.Http.Api
  ( Api
  , AuthorizeEndpoint
  , TokenEndpoint
  , IntrospectEndpoint
  , RevokeEndpoint
  , MetadataEndpoint
  , Redirected
  , Issued'
  , Inspected
  , Withdrawn
  , Described
  , api
  ) where

import Data.Proxy (Proxy (..))
import Data.Text (Text)
import Hx.OAuth2.Core.Request (Params)
import Hx.OAuth2.Http.Form ()
import Hx.OAuth2.Http.Wire
  ( IntrospectionResponse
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

type Described =
  Headers '[Header "Cache-Control" Text] Metadata

type AuthorizeEndpoint =
  "authorize"
    :> QueryString
    :> Verb 'GET 302 '[PlainText] Redirected

type TokenEndpoint =
  "token"
    :> Header "Authorization" Text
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

type MetadataEndpoint =
  ".well-known"
    :> "oauth-authorization-server"
    :> Verb 'GET 200 '[JSON] Described

type Api =
  AuthorizeEndpoint
    :<|> TokenEndpoint
    :<|> IntrospectEndpoint
    :<|> RevokeEndpoint
    :<|> MetadataEndpoint

api :: Proxy Api
api = Proxy
