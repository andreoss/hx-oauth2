module Main (main) where

import qualified Data.ByteString.Lazy.Char8 as BL
import Data.Aeson (encode)
import Data.Text (Text)
import qualified Data.Text as T
import Data.Time.Clock.POSIX (getPOSIXTime)
import Hx.OAuth2.Core.Time (Instant (..))
import Hx.OAuth2.Jose.Keys (keySetOf, renderKeySet)
import Hx.OAuth2.Jose.Sign (generateSigningKey)
import Hx.OAuth2.Store.Relational
  ( closeSchema
  , migrate
  , openSchema
  , schemaVersion
  , sweep
  )
import Jose.Jwa (JwsAlg (..))
import System.Environment (getArgs)
import System.Exit (exitFailure)
import System.IO (hPutStrLn, stderr)

main :: IO ()
main = do
  arguments <- getArgs
  case arguments of
    ["keys", "generate"] -> generate "signing"
    ["keys", "generate", name] -> generate (T.pack name)
    ["schema", "version", place] -> withSchema place (report . show)
    ["schema", "apply", place] -> apply place
    ["schema", "sweep", place] -> sweepAt place
    _ -> usage

generate :: Text -> IO ()
generate name = do
  key <- generateSigningKey 256 name RS256
  BL.putStrLn (encode (renderKeySet (keySetOf [key])))

withSchema :: String -> (Int -> IO ()) -> IO ()
withSchema place use = do
  schema <- openSchema place
  version <- schemaVersion schema
  closeSchema schema
  use version

apply :: String -> IO ()
apply place = do
  schema <- openSchema place
  version <- migrate schema
  closeSchema schema
  report ("schema at version " <> show version)

sweepAt :: String -> IO ()
sweepAt place = do
  schema <- openSchema place
  current <- getPOSIXTime
  sweep schema (Instant current)
  closeSchema schema
  report "swept"

report :: String -> IO ()
report = putStrLn

usage :: IO ()
usage = do
  hPutStrLn stderr "usage:"
  hPutStrLn stderr "  keys generate [name]"
  hPutStrLn stderr "  schema version <place>"
  hPutStrLn stderr "  schema apply <place>"
  hPutStrLn stderr "  schema sweep <place>"
  exitFailure
