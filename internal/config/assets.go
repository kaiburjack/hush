package config

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// validateAssets checks http.assets_url and http.html_cache_control and
// normalises them in place.
func (c *Config) validateAssets() []error {
	var errs []error
	if c.HTTP.AssetsURL != "" {
		u, err := normaliseAssetsURL(c.HTTP.AssetsURL)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("http.assets_url: %w", err))
		case c.FrontendURL != "":
			// Hush serves no pages then (they redirect to frontend_url), so
			// nothing would load from assets_url: the separately hosted UI
			// hosts its own assets.
			errs = append(errs, errors.New("http.assets_url has no effect with frontend_url (Hush serves no UI pages then): host the assets with the UI and unset it"))
		default:
			c.HTTP.AssetsURL = u
		}
	}
	cc, err := ParseCacheControl(c.HTTP.HTMLCacheControl)
	if err != nil {
		errs = append(errs, fmt.Errorf("http.html_cache_control: %w", err))
	} else {
		c.HTTP.HTMLCacheControl = cc.String()
	}
	return errs
}

// normaliseAssetsURL validates an asset base URL: https (http only for
// loopback hosts), a host, an optional path, no user info, query or
// fragment, and nothing that could break out of an HTML attribute or a
// CSP source list. It returns scheme://host[:port][/path] without a
// trailing slash.
func normaliseAssetsURL(s string) (string, error) {
	if strings.ContainsAny(s, "\"'<>\\` \t\r\n;,") {
		return "", errors.New("must be a plain URL (no quotes, spaces, ';' or ',')")
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", errors.New("must be an absolute https URL")
	}
	scheme := strings.ToLower(u.Scheme)
	switch {
	case scheme != "http" && scheme != "https" || u.Host == "" || u.Opaque != "" || u.Hostname() == "":
		return "", errors.New("must be an absolute https URL")
	case scheme == "http" && !isLoopback(u.Hostname()):
		return "", errors.New("must be https (http only for localhost and loopback addresses)")
	case u.User != nil:
		return "", errors.New("must not contain a user name or password")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(s, "#"):
		return "", errors.New("must not have a query or fragment")
	case u.RawPath != "":
		return "", errors.New("must not contain escaped characters in its path")
	}
	p := strings.TrimRight(u.Path, "/")
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return "", errors.New("must not contain . or .. path segments")
		}
	}
	return scheme + "://" + strings.ToLower(u.Host) + p, nil
}

// CacheControl is a validated Cache-Control value for the HTML shell:
// directive names in order, with their delta-seconds (0 for flags).
type CacheControl struct {
	names []string
	secs  map[string]int64
}

var (
	ccFlags   = []string{"public", "private", "no-cache", "no-store", "must-revalidate", "proxy-revalidate", "no-transform", "immutable"}
	ccSeconds = []string{"max-age", "s-maxage", "stale-while-revalidate", "stale-if-error"}
)

// ParseCacheControl validates http.html_cache_control: a comma-separated
// list of known response directives (each once), integer arguments for the
// ones that take seconds, and no contradictions. immutable is refused: the
// HTML shell changes with every release.
func ParseCacheControl(v string) (CacheControl, error) {
	cc := CacheControl{secs: map[string]int64{}}
	if strings.TrimSpace(v) == "" {
		return cc, errors.New(`must not be empty (the default is "no-cache")`)
	}
	for _, part := range strings.Split(v, ",") {
		name, arg, hasArg := strings.Cut(strings.TrimSpace(part), "=")
		name = strings.ToLower(strings.TrimSpace(name))
		switch {
		case name == "":
			return cc, errors.New("empty directive")
		case slices.Contains(cc.names, name):
			return cc, fmt.Errorf("%s is given twice", name)
		case slices.Contains(ccFlags, name):
			if hasArg {
				return cc, fmt.Errorf("%s takes no value", name)
			}
		case slices.Contains(ccSeconds, name):
			arg = strings.TrimSpace(arg)
			n, err := strconv.ParseInt(arg, 10, 32)
			if !hasArg || err != nil || n < 0 || strings.HasPrefix(arg, "+") {
				return cc, fmt.Errorf("%s needs a number of seconds (%s=60)", name, name)
			}
			cc.secs[name] = n
		default:
			return cc, fmt.Errorf("unknown directive %q (allowed: %s, %s=N)", name, strings.Join(ccFlags[:len(ccFlags)-1], ", "), strings.Join(ccSeconds, "=N, "))
		}
		cc.names = append(cc.names, name)
	}
	has := cc.Has
	switch {
	case has("immutable"):
		return cc, errors.New("immutable is not allowed: the HTML shell changes with every release")
	case has("public") && has("private"):
		return cc, errors.New("public and private contradict each other")
	case has("private") && (has("s-maxage") || has("proxy-revalidate")):
		return cc, errors.New("s-maxage and proxy-revalidate apply to shared caches, which private excludes")
	case has("no-store"):
		for _, n := range cc.names {
			if n != "no-store" && n != "private" && n != "no-cache" && n != "no-transform" {
				return cc, fmt.Errorf("no-store contradicts %s", n)
			}
		}
	}
	return cc, nil
}

// Has reports whether the directive is present.
func (c CacheControl) Has(name string) bool { return slices.Contains(c.names, name) }

// Seconds returns a directive's argument (0 when absent).
func (c CacheControl) Seconds(name string) int64 { return c.secs[name] }

// String is the normalised header value.
func (c CacheControl) String() string {
	parts := make([]string, len(c.names))
	for i, n := range c.names {
		parts[i] = n
		if _, ok := c.secs[n]; ok {
			parts[i] += "=" + strconv.FormatInt(c.secs[n], 10)
		}
	}
	return strings.Join(parts, ", ")
}

// BrowserReuse reports whether a browser may show a stored shell without
// asking the server first (max-age or stale-while-revalidate without
// no-cache/no-store).
func (c CacheControl) BrowserReuse() bool {
	return !c.Has("no-cache") && !c.Has("no-store") && (c.Seconds("max-age") > 0 || c.Seconds("stale-while-revalidate") > 0)
}

// SharedReuse reports whether a shared cache may serve a stored shell
// without asking the server first.
func (c CacheControl) SharedReuse() bool {
	if c.Has("private") || c.Has("no-cache") || c.Has("no-store") {
		return false
	}
	return c.Seconds("s-maxage") > 0 || c.Seconds("max-age") > 0 || c.Seconds("stale-while-revalidate") > 0
}
