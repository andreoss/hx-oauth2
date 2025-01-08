module Hx.OAuth2.Core.Detail (
  AuthorizationDetail (..),
  AuthorizationDetails,
  DetailError (..),
  noDetails,
  detailsOf,
  detailsList,
  isSubsetOf,
  parseDetails,
  renderDetails,
  detailsValue,
) where

import Data.Aeson (Value (..), decodeStrict, encode)
import Data.Aeson.Key qualified as Key
import Data.Aeson.KeyMap qualified as KeyMap
import Data.ByteString.Lazy qualified as BL
import Data.Foldable (toList)
import Data.Text (Text)
import Data.Text.Encoding qualified as TE
import Data.Vector qualified as Vector

data AuthorizationDetail = AuthorizationDetail
  { detailType :: Text
  , detailLocations :: [Text]
  , detailActions :: [Text]
  , detailValue :: Value
  }
  deriving stock (Eq, Show)

newtype AuthorizationDetails = AuthorizationDetails [AuthorizationDetail]
  deriving stock (Eq, Show)

data DetailError
  = NotAList
  | NotAnObject
  | NoType
  deriving stock (Eq, Show)

noDetails :: AuthorizationDetails
noDetails = AuthorizationDetails []

detailsOf :: [AuthorizationDetail] -> AuthorizationDetails
detailsOf = AuthorizationDetails

detailsList :: AuthorizationDetails -> [AuthorizationDetail]
detailsList (AuthorizationDetails held) = held

isSubsetOf :: AuthorizationDetails -> AuthorizationDetails -> Bool
isSubsetOf (AuthorizationDetails asked) (AuthorizationDetails granted) =
  all ((`elem` map detailValue granted) . detailValue) asked

parseDetails :: Text -> Either DetailError AuthorizationDetails
parseDetails raw = case decodeStrict (TE.encodeUtf8 raw) of
  Just (Array elements) ->
    AuthorizationDetails <$> traverse one (toList elements)
  Just _ -> Left NotAList
  Nothing -> Left NotAList
 where
  one element = case element of
    Object members -> case KeyMap.lookup "type" members of
      Just (String kind) ->
        Right
          AuthorizationDetail
            { detailType = kind
            , detailLocations = strings members "locations"
            , detailActions = strings members "actions"
            , detailValue = element
            }
      _ -> Left NoType
    _ -> Left NotAnObject
  strings members name = case KeyMap.lookup (Key.fromText name) members of
    Just (Array values) -> [value | String value <- toList values]
    _ -> []

renderDetails :: AuthorizationDetails -> Text
renderDetails = TE.decodeUtf8 . BL.toStrict . encode . detailsValue

detailsValue :: AuthorizationDetails -> Value
detailsValue (AuthorizationDetails held) =
  Array (Vector.fromList (map detailValue held))
