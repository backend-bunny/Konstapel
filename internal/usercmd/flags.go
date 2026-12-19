package usercmd

import (
	"flag"
	"io"
)

// EvidenceCommand is a command of evidence with its one-line description.
type EvidenceCommand struct {
	Name, Short string
}

// EvidenceCommands are the commands of evidence in usage order.
var EvidenceCommands = []EvidenceCommand{
	{"register", "create an EvidenceAttachment record for a document"},
	{"upload", "send the registered document to the download service"},
	{"download", "fetch and verify the committed document"},
	{"status", "show identity, validity, associations and storage state"},
}

// Flags returns a new flag set with the flags of the user command
// command; for evidence, of its command sub (sub is ignored for the other
// commands). The parsers of the commands define their flags with the same
// functions, so the set has exactly the flags, defaults and usage that the
// command accepts. Nothing is parsed and the set writes nothing. ok is false
// for an unknown command or evidence command.
//
// Flags only describes the flags. It is not completion code: the command
// tree of the native CLI (internal/cli) builds completion from it.
func Flags(command, sub string) (fs *flag.FlagSet, ok bool) {
	name := command
	if command == "evidence" {
		name += " " + sub
	}
	fs = flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	switch command {
	case "preview":
		definePreviewFlags(fs, "")
	case "replay":
		defineReplayFlags(fs)
	case "status":
		(&statusCmd{}).defineFlags(fs)
	case "evidence":
		if _, ok := (&evidenceCmd{}).defineFlags(fs, sub); !ok {
			return nil, false
		}
	default:
		return nil, false
	}
	return fs, true
}
