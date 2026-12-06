package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// fileConfig is ~/.config/hush/config.yaml.
type fileConfig struct {
	URL        string `yaml:"url"`
	API        string `yaml:"api"`
	APIToken   string `yaml:"api-token"`
	Expiration string `yaml:"expiration"`
	OneTime    *bool  `yaml:"one-time"`
}

func defaultConfigPath(e env) (string, error) {
	if x := e.getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "hush", "config.yaml"), nil
	}
	home, err := e.homeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "hush", "config.yaml"), nil
}

// loadConfig reads the config file. A missing default file is not an error;
// a missing explicitly named file is.
func loadConfig(path string, explicit bool, e env) (fileConfig, error) {
	var c fileConfig
	if path == "" {
		p, err := defaultConfigPath(e)
		if err != nil && explicit {
			return c, usageErr("config: cannot locate the default config file: %v", err)
		}
		if p == "" {
			// No home directory means no default config file: the same as a
			// missing one, which is not an error.
			return c, nil
		}
		path = p
	}
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the user's own config file (--config or the default location)
	if err != nil {
		if !explicit && errors.Is(err, fs.ErrNotExist) {
			return c, nil
		}
		return c, usageErr("config %s: %v", path, err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return c, usageErr("config %s: %v", path, err)
	}
	if c.APIToken != "" {
		if st, err := os.Stat(path); err == nil && st.Mode().Perm()&0o077 != 0 {
			outf(e.stderr, "hush-cli: warning: %s contains an API token but is readable by other users (chmod 600 it)\n", path)
		}
	}
	return c, nil
}

// pick returns the first non-empty value: flag, env, file, default.
func pick(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func parseBool(name, s string) (bool, error) {
	b, err := strconv.ParseBool(strings.TrimSpace(s))
	if err != nil {
		return false, usageErr("%s: %q is not true or false", name, s)
	}
	return b, nil
}

// flagSet returns a FlagSet that reports errors as usage errors.
func flagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

// parseInterspersed parses flags that may appear before or after positional
// arguments (e.g. "open LINK -o out").
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, usageErr("%v", err)
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		if rest[0] == "--" {
			return append(pos, rest[1:]...), nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

func flagWasSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

var durRe = regexp.MustCompile(`^(\d+)([smhdw])`)

// parseExpiration parses positive whole durations with s/m/h/d/w units, in
// combinations like 1d12h, into seconds (Yopass CLI semantics). Fractions,
// bare numbers, zero, negative values and overflow are rejected.
func parseExpiration(s string) (int64, error) {
	in := strings.TrimSpace(s)
	if in == "" {
		return 0, usageErr("expiration is empty")
	}
	unit := map[string]int64{"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 7 * 86400}
	var total int64
	rest := in
	for rest != "" {
		m := durRe.FindStringSubmatch(rest)
		if m == nil {
			return 0, usageErr("expiration %q: use whole numbers with s, m, h, d or w (e.g. 1h, 1d12h, 2w)", s)
		}
		n, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil || n > math.MaxInt64/unit[m[2]] {
			return 0, usageErr("expiration %q is too long", s)
		}
		add := n * unit[m[2]]
		if total > math.MaxInt64-add {
			return 0, usageErr("expiration %q is too long", s)
		}
		total += add
		rest = rest[len(m[0]):]
	}
	if total <= 0 {
		return 0, usageErr("expiration %q must be longer than zero", s)
	}
	return total, nil
}

func formatSeconds(sec int64) string {
	switch {
	case sec%(7*86400) == 0:
		return fmt.Sprintf("%dw", sec/(7*86400))
	case sec%86400 == 0:
		return fmt.Sprintf("%dd", sec/86400)
	case sec%3600 == 0:
		return fmt.Sprintf("%dh", sec/3600)
	case sec%60 == 0:
		return fmt.Sprintf("%dm", sec/60)
	}
	return fmt.Sprintf("%ds", sec)
}
