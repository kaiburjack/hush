package config

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

// warnSecretFile is how unsafe permissions are reported (loader.warn).
func warnSecretFile(path string, mode os.FileMode) {
	slog.Warn("secret file is readable by group or others; restrict it to the server's user (chmod 600)",
		"path", path, "mode", fmt.Sprintf("%04o", mode.Perm()))
}

// dockerSecretsDir holds Compose/Docker secrets (loader.dockerDir).
// Non-swarm Compose secrets are bind mounts that keep the host file's mode
// (often 0644/0444, needed for a non-root container user), so their
// permissions aren't warned about.
const dockerSecretsDir = "/run/secrets/"

// readSecretFile reads a *_file secret: the whole file minus one trailing
// newline. Errors name the setting (key), never the file's path or content:
// the setting says where to look.
func (l loader) readSecretFile(key, path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // G304: *_file paths are set by the operator in the config, not by request input
	if err != nil {
		return "", fmt.Errorf("%s: cannot read the file: %w", key, errors.Unwrap(err))
	}
	defer func() { _ = f.Close() }() // read-only: Close cannot lose data
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s: not a regular file", key)
	}
	if st.Size() > 64<<10 {
		return "", fmt.Errorf("%s: the file is larger than 64 KiB", key)
	}
	if st.Mode().Perm()&0o077 != 0 && !underDir(path, l.dockerDir) {
		l.warn(path, st.Mode())
	}
	b := make([]byte, st.Size())
	if _, err := f.ReadAt(b, 0); err != nil && st.Size() > 0 {
		return "", fmt.Errorf("%s: cannot read the file", key)
	}
	v := string(b)
	if strings.HasSuffix(v, "\r\n") {
		v = strings.TrimSuffix(v, "\r\n")
	} else {
		v = strings.TrimSuffix(v, "\n")
	}
	return v, nil
}

// underDir reports whether path is inside dir (which ends in "/").
func underDir(path, dir string) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	return strings.HasPrefix(filepath.Clean(abs)+"/", dir)
}

// resolveSecretFiles fills secret values from their *_file twins. Setting
// both a value and its file is an error.
func (l loader) resolveSecretFiles(c *Config) error {
	var errs []error
	one := func(key string, value *string, file string) {
		if file == "" {
			return
		}
		if *value != "" {
			errs = append(errs, fmt.Errorf("%s and %s_file are both set; use one", key, key))
			return
		}
		v, err := l.readSecretFile(key+"_file", file)
		if err != nil {
			errs = append(errs, err)
			return
		}
		*value = v
	}
	one("database.password", &c.Database.Password, c.Database.PasswordFile)
	one("database.sentinel_password", &c.Database.SentinelPassword, c.Database.SentinelPasswordFile)
	one("files.s3.secret_key", &c.Files.S3.SecretKey, c.Files.S3.SecretKeyFile)
	one("auth.client_secret", &c.Auth.ClientSecret, c.Auth.ClientSecretFile)
	one("auth.session_key", &c.Auth.SessionKey, c.Auth.SessionKeyFile)
	one("smtp.password", &c.SMTP.Password, c.SMTP.PasswordFile)
	for i := range c.Webhooks {
		one(fmt.Sprintf("webhooks[%d].secret", i), &c.Webhooks[i].Secret, c.Webhooks[i].SecretFile)
	}
	if f := c.Auth.APITokensFile; f != "" {
		v, err := l.readSecretFile("auth.api_tokens_file", f)
		if err != nil {
			errs = append(errs, err)
		} else {
			for _, line := range strings.Split(v, "\n") {
				line = strings.TrimSpace(line)
				if line != "" && !strings.HasPrefix(line, "#") {
					c.Auth.APITokens = append(c.Auth.APITokens, line)
				}
			}
		}
	}
	return errors.Join(errs...)
}
