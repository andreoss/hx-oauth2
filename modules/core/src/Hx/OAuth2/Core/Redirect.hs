module Hx.OAuth2.Core.Redirect (
  RedirectError (..),
  RedirectKind (..),
  ValidRedirect,
  redirectValue,
  redirectKind,
  parseRedirect,
  matchesRegistered,
  selectRedirect,
  appendQuery,
  appendQueryTo,
) where

import Data.List (find, intercalate)
import Data.Text (Text)
import Data.Text qualified as T
import Hx.OAuth2.Core.Types (RedirectUri (..))
import Network.URI qualified as U

data RedirectError
  = NotAbsolute
  | CarriesFragment
  | MissingAuthority
  | CarriesUserInfo
  | InsecureScheme
  | PrivateSchemeNotReverseDns
  | NoRedirectRegistered
  | RedirectNotRegistered
  | RedirectRequired
  deriving stock (Eq, Show)

data RedirectKind
  = Loopback
  | Secure
  | PrivateScheme
  deriving stock (Eq, Show)

data ValidRedirect = ValidRedirect
  { redirectValue :: RedirectUri
  , redirectKind :: RedirectKind
  , redirectWithoutPort :: Text
  }
  deriving stock (Eq, Show)

parseRedirect :: Text -> Either RedirectError ValidRedirect
parseRedirect raw = do
  uri <- maybe (Left NotAbsolute) Right (U.parseURI (T.unpack raw))
  ensure CarriesFragment (null (U.uriFragment uri))
  let scheme = T.toLower (T.pack (U.uriScheme uri))
  case U.uriAuthority uri of
    Nothing -> privateScheme raw scheme
    Just auth -> do
      ensure CarriesUserInfo (null (U.uriUserInfo auth))
      let host = T.toLower (T.pack (U.uriRegName auth))
      if scheme == "https:"
        then do
          ensure MissingAuthority (not (T.null host))
          pure (ValidRedirect (RedirectUri raw) Secure raw)
        else
          if scheme == "http:"
            then do
              ensure InsecureScheme (isLoopback host)
              pure (ValidRedirect (RedirectUri raw) Loopback (stripPort uri auth))
            else privateScheme raw scheme
 where
  ensure e ok = if ok then Right () else Left e

privateScheme :: Text -> Text -> Either RedirectError ValidRedirect
privateScheme raw scheme
  | scheme `elem` ["http:", "https:"] = Left InsecureScheme
  | T.any (== '.') (T.dropEnd 1 scheme) =
      Right (ValidRedirect (RedirectUri raw) PrivateScheme raw)
  | otherwise = Left PrivateSchemeNotReverseDns

isLoopback :: Text -> Bool
isLoopback h = h `elem` ["127.0.0.1", "[::1]"]

stripPort :: U.URI -> U.URIAuth -> Text
stripPort uri auth =
  T.pack (U.uriToString id uri{U.uriAuthority = Just auth{U.uriPort = ""}} "")

matchesRegistered :: ValidRedirect -> ValidRedirect -> Bool
matchesRegistered requested registered =
  case (redirectKind requested, redirectKind registered) of
    (Loopback, Loopback) ->
      redirectWithoutPort requested == redirectWithoutPort registered
    _ -> redirectValue requested == redirectValue registered

selectRedirect
  :: [ValidRedirect]
  -> Maybe ValidRedirect
  -> Either RedirectError ValidRedirect
selectRedirect registered requested =
  case (registered, requested) of
    ([], _) -> Left NoRedirectRegistered
    (_, Just r) ->
      maybe
        (Left RedirectNotRegistered)
        Right
        (find (matchesRegistered r) registered)
    ([only], Nothing) -> Right only
    (_ : _, Nothing) -> Left RedirectRequired

appendQuery :: ValidRedirect -> [(Text, Text)] -> Text
appendQuery redirect =
  appendQueryTo (case redirectValue redirect of RedirectUri t -> t)

appendQueryTo :: Text -> [(Text, Text)] -> Text
appendQueryTo raw params = case params of
  [] -> raw
  _ -> raw <> separator <> rendered
 where
  separator = if T.any (== '?') raw then "&" else "?"
  rendered = T.pack (intercalate "&" (map pair params))
  pair (k, v) = escape k <> "=" <> escape v
  escape = U.escapeURIString U.isUnreserved . T.unpack
