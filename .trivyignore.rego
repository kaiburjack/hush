# Trivy ignore policy (trivy.yaml: ignore-policy): findings to drop, each
# for one package and with the reason. Trivy reports every part of an
# `A OR B` licence expression as a finding of its own.
package trivy

import rego.v1

default ignore := false

# libcap/psx (via github.com/landlock-lsm/go-landlock, internal/sandbox) is
# "BSD-3-Clause OR GPL-2.0-only"; Hush uses it under BSD-3-Clause.
ignore if {
	input.Type == "license"
	input.PkgName == "kernel.org/pub/linux/libs/security/libcap/psx"
	input.Name == "GPL-2.0-only"
}
