package main

import (
	"errors"
	"flag"
	"io"

	"github.com/HBTGmbH/hush/internal/passgen"
)

// genFlags are send's --generate options (docs/DESIGN.md §4.13): the same
// generator, defaults and limits as the web app.
type genFlags struct {
	generate, passphrase                  *bool
	length, words                         *int
	upper, lower, digits, symbols, avoid  *bool
	separator                             *string
	capitalize, addDigit                  *bool
	charFlags, phraseFlags, generateFlags []string
}

func addGenerateFlags(fs *flag.FlagSet) *genFlags {
	d := passgen.Defaults()
	g := &genFlags{
		generate:   fs.Bool("generate", false, ""),
		passphrase: fs.Bool("passphrase", false, ""),
		length:     fs.Int("length", d.Length, ""),
		upper:      fs.Bool("upper", d.Upper, ""),
		lower:      fs.Bool("lower", d.Lower, ""),
		digits:     fs.Bool("digits", d.Digits, ""),
		symbols:    fs.Bool("symbols", d.Symbols, ""),
		avoid:      fs.Bool("avoid-lookalikes", d.AvoidLookalikes, ""),
		words:      fs.Int("words", d.Words, ""),
		separator:  fs.String("separator", "-", ""),
		capitalize: fs.Bool("capitalize", d.Capitalize, ""),
		addDigit:   fs.Bool("add-digit", d.AddDigit, ""),
	}
	g.charFlags = []string{"length", "upper", "lower", "digits", "symbols", "avoid-lookalikes"}
	g.phraseFlags = []string{"words", "separator", "capitalize", "add-digit"}
	g.generateFlags = append(append([]string{"passphrase"}, g.charFlags...), g.phraseFlags...)
	return g
}

// separatorNames: --separator takes the character itself or a name (a space
// or an empty argument are awkward to type).
var separatorNames = map[string]string{"-": "-", ".": ".", "_": "_", " ": " ", "space": " ", "": "", "none": ""}

// options returns the generator options, or nil without --generate. Options
// that don't apply are refused rather than ignored.
func (g *genFlags) options(fs *flag.FlagSet) (*passgen.Options, error) {
	if !*g.generate {
		for _, name := range g.generateFlags {
			if flagWasSet(fs, name) {
				return nil, usageErr("send: --%s only applies to --generate", name)
			}
		}
		return nil, nil
	}
	o := passgen.Defaults()
	if *g.passphrase {
		for _, name := range g.charFlags {
			if flagWasSet(fs, name) {
				return nil, usageErr("send: --%s applies to character passwords, not to --passphrase", name)
			}
		}
		sep, ok := separatorNames[*g.separator]
		if !ok {
			return nil, usageErr(`send: --separator must be one of "-", ".", "_", space or none`)
		}
		o.Kind, o.Words, o.Separator, o.Capitalize, o.AddDigit = passgen.KindPassphrase, *g.words, sep, *g.capitalize, *g.addDigit
	} else {
		for _, name := range g.phraseFlags {
			if flagWasSet(fs, name) {
				return nil, usageErr("send: --%s only applies to --passphrase", name)
			}
		}
		o.Length, o.Upper, o.Lower, o.Digits, o.Symbols, o.AvoidLookalikes = *g.length, *g.upper, *g.lower, *g.digits, *g.symbols, *g.avoid
	}
	var pe *passgen.Error
	if err := o.Validate(); errors.As(err, &pe) {
		flagName := map[string]string{"length": "--length", "too_short": "--length", "words": "--words",
			"no_classes": "--upper, --lower, --digits and --symbols", "separator": "--separator"}[pe.Code]
		return nil, usageErr("send: %s: %s", flagName, pe.Msg)
	}
	return &o, nil
}

// generated is a value made by --generate, shown once on stderr.
type generated struct {
	value string
	bits  float64
	kind  passgen.Kind
}

// newGenerated draws the secret with crypto/rand.
func newGenerated(o passgen.Options) (*generated, error) {
	v, bits, err := passgen.New(o)
	if err != nil {
		return nil, usageErr("send: --generate: %v", err)
	}
	return &generated{value: v, bits: bits, kind: o.Kind}, nil
}

// show prints the generated value once, with its strength, on stderr (also
// when stderr is not a terminal: the sender needs it, and stdout carries
// only the link).
func (g *generated) show(w io.Writer) {
	what := "password"
	if g.kind == passgen.KindPassphrase {
		what = "passphrase"
	}
	outf(w, "Generated %s (about %d bits; shown only now, keep it private): %s\n", what, passgen.DisplayBits(g.bits), g.value)
}
