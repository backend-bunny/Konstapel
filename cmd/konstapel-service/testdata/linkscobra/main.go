// Command linkscobra is the positive control of the build boundary tests:
// it links Cobra only through its cli package, as a command tree would.
// It is test data and never ships.
package main

import "github.com/backend-bunny/Konstapel/cmd/konstapel-service/testdata/linkscobra/cli"

func main() { _ = cli.Root().Execute() }
