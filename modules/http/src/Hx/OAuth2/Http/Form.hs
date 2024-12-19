{-# OPTIONS_GHC -Wno-orphans #-}

module Hx.OAuth2.Http.Form () where

import Hx.OAuth2.Core.Request (Params, fromPairs)
import Web.FormUrlEncoded (FromForm (..), toListStable)

instance FromForm Params where
  fromForm = Right . fromPairs . toListStable
