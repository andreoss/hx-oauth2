module Hx.OAuth2.Http.Api
  ( Api
  , AuthorizeEndpoint
  , TokenEndpoint
  , Redirected
  , Issued'
  , api
  ) where

import Data.Proxy (Proxy (..))
import Data.Text (Text)
import Hx.OAuth2.Core.Request (Params)
import Hx.OAuth2.Http.Form ()
import Hx.OAuth2.Http.Wire (TokenResponse)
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

type AuthorizeEndpoint =
  "authorize"
    :> QueryString
    :> Verb 'GET 302 '[PlainText] Redirected

type TokenEndpoint =
  "token"
    :> Header "Authorization" Text
    :> ReqBody '[FormUrlEncoded] Params
    :> Verb 'POST 200 '[JSON] Issued'

type Api = AuthorizeEndpoint :<|> TokenEndpoint

api :: Proxy Api
api = Proxy
