module Hx.OAuth2.Client.Resource (
  Challenge (..),
  Verified (..),
  Requirement (..),
  bearerOf,
  renderChallenge,
  verifyByInspection,
  protect,
  stepUp,
) where

import Data.CaseInsensitive qualified as CI
import Data.Either (fromRight)
import Data.Maybe (fromMaybe, isJust)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Hx.OAuth2.Client.Http (Failure, Session, introspectToken)
import Hx.OAuth2.Core.Scope (Scopes)
import Hx.OAuth2.Core.Scope qualified as Scope
import Hx.OAuth2.Core.Types (
  ClientId (..),
  ResourceIndicator (..),
  Subject (..),
 )
import Hx.OAuth2.Http.Wire (IntrospectionResponse (..))
import Network.HTTP.Types (
  forbidden403,
  unauthorized401,
 )
import Network.Wai (Middleware, requestHeaders, responseLBS)

data Challenge = Challenge
  { challengeError :: Maybe Text
  , challengeDescription :: Text
  , challengeScope :: Scopes
  }
  deriving stock (Eq, Show)

data Verified = Verified
  { verifiedClient :: ClientId
  , verifiedSubject :: Maybe Subject
  , verifiedScope :: Scopes
  }
  deriving stock (Eq, Show)

data Requirement = Requirement
  { requiredScope :: Scopes
  , requiredAudience :: Maybe ResourceIndicator
  }

bearerOf :: [(Text, Text)] -> Maybe Text
bearerOf headers = do
  raw <- lookup "authorization" [(T.toLower k, v) | (k, v) <- headers]
  case T.splitAt 7 raw of
    (prefix, value) | T.toLower prefix == "bearer " -> Just (T.strip value)
    _ -> Nothing

renderChallenge :: Challenge -> Text
renderChallenge challenge =
  T.intercalate
    ", "
    ( ("Bearer realm=\"resource\"" :)
        ( [ "error=\"" <> name <> "\""
          | Just name <- [challengeError challenge]
          ]
            <> [ "error_description=\"" <> challengeDescription challenge <> "\""
               | isJust (challengeError challenge)
               ]
            <> [ "scope=\"" <> Scope.renderScopes (challengeScope challenge) <> "\""
               | not (Scope.isEmpty (challengeScope challenge))
               ]
        )
    )

verifyByInspection
  :: Session
  -> Requirement
  -> Text
  -> IO (Either Challenge Verified)
verifyByInspection session requirement token = do
  outcome <- introspectToken session token
  pure (decide outcome)
 where
  decide :: Either Failure IntrospectionResponse -> Either Challenge Verified
  decide (Left _) = Left (invalid "the credential could not be checked")
  decide (Right answer)
    | not (introspectedActive answer) =
        Left (invalid "the credential is not active")
    | not (requiredScope requirement `Scope.isSubsetOf` held answer) =
        Left
          Challenge
            { challengeError = Just "insufficient_scope"
            , challengeDescription = "more is needed than was granted"
            , challengeScope = requiredScope requirement
            }
    | not (audienceHolds answer) = Left (invalid "the credential is for elsewhere")
    | otherwise =
        Right
          Verified
            { verifiedClient = ClientId (fromMaybe "" (introspectedClient answer))
            , verifiedSubject = fmap Subject (introspectedSubject answer)
            , verifiedScope = held answer
            }
  held answer =
    fromRight Scope.empty $
      Scope.parseScopes (fromMaybe "" (introspectedScope answer))
  audienceHolds answer = case requiredAudience requirement of
    Nothing -> True
    Just (ResourceIndicator wanted) ->
      wanted `elem` introspectedAudience answer
  invalid detail =
    Challenge (Just "invalid_token") detail Scope.empty

protect :: (Text -> IO (Either Challenge Verified)) -> Middleware
protect check next request respond =
  case bearerOf (headersOf request) of
    Nothing -> respond (refusal unauthorized401 missing)
    Just token -> do
      outcome <- check token
      case outcome of
        Left challenge
          | challengeError challenge == Just "insufficient_scope" ->
              respond (refusal forbidden403 challenge)
          | otherwise -> respond (refusal unauthorized401 challenge)
        Right _ -> next request respond
 where
  headersOf given =
    [ (TE.decodeUtf8 (original name), TE.decodeUtf8 value)
    | (name, value) <- requestHeaders given
    ]
  original = CI.original
  missing = Challenge Nothing "a credential is needed" Scope.empty
  refusal status challenge =
    responseLBS
      status
      [(hAuthenticate, TE.encodeUtf8 (renderChallenge challenge))]
      ""
  hAuthenticate = "WWW-Authenticate"

stepUp :: [Text] -> Maybe Int -> Challenge
stepUp wanted olderThan =
  Challenge
    { challengeError = Just "insufficient_user_authentication"
    , challengeDescription = describedBy wanted olderThan
    , challengeScope = Scope.empty
    }
 where
  describedBy [] Nothing = "a stronger authentication is needed"
  describedBy values Nothing =
    "one of " <> T.intercalate " " values <> " is needed"
  describedBy [] (Just age) =
    "an authentication newer than " <> T.pack (show age) <> " seconds is needed"
  describedBy values (Just age) =
    "one of "
      <> T.intercalate " " values
      <> " newer than "
      <> T.pack (show age)
      <> " seconds is needed"
