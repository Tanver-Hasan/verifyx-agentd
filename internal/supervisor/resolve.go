package supervisor

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

// Names and variables that locate the transport binary.
const (
	// BundledName is the transport's file name (".exe" added on Windows)
	// and its argv[0].
	BundledName = "verifyx-transport"
	// EnvTransport names the transport binary's path.
	EnvTransport = "VERIFYX_TRANSPORT"
	// envTransportLegacy is the deprecated, undocumented alias of
	// EnvTransport.
	envTransportLegacy = "VERIFYX_CLOUDFLARED"
	// upstreamName is the upstream project's own binary name: the last,
	// undocumented PATH fallback, for source builds only.
	upstreamName = "cloudflared"
)

// Where Resolve found the transport binary.
const (
	SourceFlag        = "flag"
	SourceEnvironment = "environment"
	SourceBundled     = "bundled"
	// SourceLegacy is the deprecated flag or variable.
	SourceLegacy = "deprecated_setting"
	SourcePath   = "path"
	// SourceFallback is the last PATH fallback; the binary may not exist.
	SourceFallback = "path_fallback"
)

// Binary is a resolved transport binary.
type Binary struct {
	Path   string
	Source string
}

// executable is os.Executable, replaced in tests.
var executable = os.Executable

// bundledFileName is BundledName with the platform's executable suffix.
func bundledFileName(goos string) string {
	if goos == "windows" {
		return BundledName + ".exe"
	}
	return BundledName
}

// siblingTransport returns the bundled transport next to the running
// agent's executable, if there is one.
func siblingTransport() (string, bool) {
	exe, err := executable()
	if err != nil {
		return "", false
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	p := filepath.Join(filepath.Dir(exe), bundledFileName(runtime.GOOS))
	if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
		return p, true
	}
	return "", false
}

// Resolve finds the transport binary, in this order:
//
//  1. flagPath (--transport);
//  2. VERIFYX_TRANSPORT;
//  3. verifyx-transport (verifyx-transport.exe on Windows) next to the
//     agent's own executable: the copy every release archive ships;
//  4. the deprecated flag value legacyFlagPath, then the deprecated
//     variable. They come after the bundled copy so that an upgrade from a
//     release without one moves to the pinned transport it now ships;
//  5. verifyx-transport on PATH;
//  6. the upstream binary name on PATH (source builds; undocumented).
//
// Explicit, documented settings win over the bundled copy so that an
// operator can always choose the binary.
func Resolve(flagPath, legacyFlagPath string) Binary {
	if flagPath != "" {
		return Binary{flagPath, SourceFlag}
	}
	if v := os.Getenv(EnvTransport); v != "" {
		return Binary{v, SourceEnvironment}
	}
	if p, ok := siblingTransport(); ok {
		return Binary{p, SourceBundled}
	}
	if legacyFlagPath != "" {
		return Binary{legacyFlagPath, SourceLegacy}
	}
	if v := os.Getenv(envTransportLegacy); v != "" {
		return Binary{v, SourceLegacy}
	}
	if _, err := exec.LookPath(BundledName); err == nil {
		return Binary{BundledName, SourcePath}
	}
	return Binary{upstreamName, SourceFallback}
}

// LegacySettingInUse reports whether the deprecated variable is set, so the
// caller can print a deprecation note.
func LegacySettingInUse() bool {
	return os.Getenv(envTransportLegacy) != ""
}

// ResolveBinary returns path when it is set, else the binary Resolve finds
// without flags.
func ResolveBinary(path string) string {
	return Resolve(path, "").Path
}
