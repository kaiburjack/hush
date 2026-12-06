package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// validateFrontend checks frontend_url and http.cors.allowed_origins (after
// public_url was normalised) and normalises them in place.
func (c *Config) validateFrontend() []error {
	var errs []error
	if c.FrontendURL != "" {
		if o, err := CanonicalOrigin(c.FrontendURL); err != nil {
			errs = append(errs, fmt.Errorf("frontend_url: %w", err))
		} else {
			c.FrontendURL = o
			if err := secureOrigin(o); err != nil {
				errs = append(errs, fmt.Errorf("frontend_url: %w", err))
			}
			if o == c.PublicURL {
				errs = append(errs, errors.New("frontend_url must differ from public_url (leave it empty to use the embedded UI)"))
			}
		}
	}
	var origins []string
	for i, v := range c.HTTP.CORS.AllowedOrigins {
		v = strings.TrimSpace(v)
		switch {
		case v == "*":
			errs = append(errs, fmt.Errorf(`http.cors.allowed_origins[%d]: "*" is not allowed: the API is called with credentials (session cookies), so every origin must be listed exactly`, i))
			continue
		case strings.EqualFold(v, "null"):
			errs = append(errs, fmt.Errorf(`http.cors.allowed_origins[%d]: "null" (sandboxed frames, file: and data: URLs) is never allowed`, i))
			continue
		}
		o, err := CanonicalOrigin(v)
		if err == nil {
			err = secureOrigin(o)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("http.cors.allowed_origins[%d]: %w", i, err))
			continue
		}
		if !slices.Contains(origins, o) {
			origins = append(origins, o)
		}
	}
	c.HTTP.CORS.AllowedOrigins = origins
	if c.FrontendURL == "" && len(origins) == 0 {
		return errs
	}
	if c.PublicURL == "" {
		return append(errs, errors.New("frontend_url and http.cors.allowed_origins require public_url (the API's own origin: the sign-in callback, cookies and links are built from it)"))
	}
	if site := c.CrossSiteOrigin(); site != "" && !strings.HasPrefix(c.PublicURL, "https://") {
		errs = append(errs, fmt.Errorf("%s is cross-site to public_url: session cookies must then be SameSite=None; Secure, which needs an https public_url "+
			"(or host the UI on the same site as the API, e.g. ui.example.com and api.example.com)", site))
	}
	return errs
}

// secureOrigin requires https, except for loopback hosts (development).
func secureOrigin(origin string) error {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" && !isLoopback(u.Hostname()) {
		return errors.New("must be https (http only for localhost and loopback addresses)")
	}
	return nil
}

// CORSOrigins returns the origins that may call the API with credentials:
// frontend_url's and http.cors.allowed_origins (as normalised by Validate).
func (c *Config) CORSOrigins() []string {
	var out []string
	if c.FrontendURL != "" {
		out = append(out, c.FrontendURL)
	}
	for _, o := range c.HTTP.CORS.AllowedOrigins {
		if !slices.Contains(out, o) {
			out = append(out, o)
		}
	}
	return out
}

// CrossSiteOrigin returns the first CORS origin that is not on the same
// site as public_url ("" when there is none). Browsers send SameSite=Lax
// cookies on same-site requests (ui.example.com -> api.example.com), but a
// cross-site UI needs SameSite=None cookies.
func (c *Config) CrossSiteOrigin() string {
	for _, o := range c.CORSOrigins() {
		if !SameSite(o, c.PublicURL) {
			return o
		}
	}
	return ""
}

// SameSite reports whether two origins are the same site as browsers define
// it for cookies (schemeful same-site): the same scheme and the same
// registrable domain (eTLD+1, by the public suffix list), or the same IP
// address or single-label host. Ports do not matter.
func SameSite(a, b string) bool {
	ua, err := url.Parse(a)
	if err != nil {
		return false
	}
	ub, err := url.Parse(b)
	if err != nil || ua.Hostname() == "" || !strings.EqualFold(ua.Scheme, ub.Scheme) {
		return false
	}
	return registrableDomain(ua.Hostname()) == registrableDomain(ub.Hostname())
}

// registrableDomain is host's eTLD+1; an IP address, a single label
// (localhost) or a public suffix itself (github.io) is its own site.
func registrableDomain(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if net.ParseIP(host) != nil {
		return host
	}
	d, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return host
	}
	return d
}
