module Hx.OAuth2.Client.Endpoints
  ( Endpoints (..)
  , endpointsOf
  , endpointsUnder
  ) where

import Data.Text (Text)
import Hx.OAuth2.Core.Types (Issuer (..))
import Hx.OAuth2.Http.Wire (Metadata (..))

data Endpoints = Endpoints
  { endpointIssuer :: Issuer
  , endpointAuthorization :: Text
  , endpointToken :: Text
  , endpointIntrospection :: Maybe Text
  , endpointRevocation :: Maybe Text
  , endpointDevice :: Maybe Text
  , endpointKeys :: Maybe Text
  }
  deriving stock (Eq, Show)

endpointsOf :: Metadata -> Endpoints
endpointsOf document =
  Endpoints
    { endpointIssuer = Issuer (metadataIssuer document)
    , endpointAuthorization = metadataAuthorizationEndpoint document
    , endpointToken = metadataTokenEndpoint document
    , endpointIntrospection = Just (metadataIntrospectionEndpoint document)
    , endpointRevocation = Just (metadataRevocationEndpoint document)
    , endpointDevice = Just (metadataDeviceEndpoint document)
    , endpointKeys = Just (metadataKeysUri document)
    }

endpointsUnder :: Text -> Endpoints
endpointsUnder base =
  Endpoints
    { endpointIssuer = Issuer base
    , endpointAuthorization = base <> "/authorize"
    , endpointToken = base <> "/token"
    , endpointIntrospection = Nothing
    , endpointRevocation = Nothing
    , endpointDevice = Nothing
    , endpointKeys = Nothing
    }
