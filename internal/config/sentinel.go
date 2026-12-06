package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// refusedSentinelOptions send commands to replicas (store.RefusedSentinelOptions;
// config does not import the store). Hush writes on every request, a one-time
// read included, so it must always talk to the primary.
var refusedSentinelOptions = []string{"replica_only", "route_by_latency", "route_randomly", "use_disconnected_replicas"}

// validateRedisURL checks database.url for the redis driver, and the
// Sentinel settings. Errors never echo the URL: it may carry passwords.
func (d Database) validateRedisURL() []error {
	u, err := url.Parse(d.URL)
	if err != nil || (u.Scheme != "redis" && u.Scheme != "rediss") || u.Host == "" {
		return []error{errors.New("database.url must be a redis:// or rediss:// URL with a host (value not shown)")}
	}
	q := u.Query()
	if !q.Has("master_name") {
		if d.SentinelUsername != "" || d.SentinelPassword != "" {
			return []error{errors.New("database.sentinel_username / sentinel_password(_file) need a Sentinel database.url (with ?master_name=...)")}
		}
		return nil
	}
	var errs []error
	if strings.TrimSpace(q.Get("master_name")) == "" || len(q["master_name"]) > 1 {
		errs = append(errs, errors.New("database.url: master_name must name the Sentinel master set once (sentinel monitor <name> ...)"))
	}
	if _, port, err := net.SplitHostPort(u.Host); err != nil || port == "" {
		errs = append(errs, errors.New("database.url: the first Sentinel must be host:port (e.g. sentinel-1:26379)"))
	}
	for i, a := range q["addr"] {
		if h, p, err := net.SplitHostPort(a); err != nil || h == "" || p == "" {
			errs = append(errs, fmt.Errorf("database.url: addr parameter %d must be a Sentinel host:port", i+1))
		}
	}
	for _, k := range refusedSentinelOptions {
		if q.Has(k) {
			errs = append(errs, fmt.Errorf("database.url: %s is not supported with Sentinel: Hush writes on every request (one-time reads too) and must always use the primary", k))
		}
	}
	if p := strings.Trim(u.Path, "/"); strings.Contains(p, "/") {
		errs = append(errs, errors.New("database.url: the path must be the database number only (e.g. /0)"))
	}
	return errs
}
