package main

import (
	"flag"
	"fmt"
	"os"
	"runtime"
	"time"

	"nativesso/internal/config"
	"nativesso/internal/update"
	"nativesso/internal/version"
)

const updateUsage = `usage:
  nativesso update keygen                       create a release signing key pair (release engineers)
  nativesso update sign --binary F --version X.Y.Z --key PRIVKEY_FILE [--os linux --arch amd64] [--channel stable] [--valid-days 90]
                                                write F.manifest.json and F.manifest.sig (bound to the product, the channel and an expiry)
  nativesso update verify --binary F --pubkey PUBKEY_FILE
  nativesso update apply --binary F --pubkey PUBKEY_FILE [--target PATH] [--allow-downgrade] [--allow-unbound-manifest] [--trust-local-key]
  nativesso update rollback --pubkey PUBKEY_FILE [--target PATH] [--allow-unbound-manifest] [--trust-local-key] (supply the signed .previous.manifest.* files)

For networks without internet access: transfer the binary, its .manifest.json and
.manifest.sig, and verify them against a public key you obtained out of band.
A release build has the fingerprint of the release key built in; --pubkey must then be that key. A build without one
(development) trusts the key it is given and prints its fingerprint so you can compare it with one obtained out of band.
apply keeps the old binary as PATH.previous and does not restart services.`

func runUpdate(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%s", updateUsage)
	}
	flags := flag.NewFlagSet("update "+args[0], flag.ContinueOnError)
	binary := flags.String("binary", "", "release binary")
	ver := flags.String("version", "", "version being signed")
	keyFile := flags.String("key", "", "private key file")
	pubFile := flags.String("pubkey", os.Getenv("NATIVESSO_UPDATE_PUBKEY_FILE"), "public key file")
	goos := flags.String("os", runtime.GOOS, "target OS")
	goarch := flags.String("arch", runtime.GOARCH, "target architecture")
	target := flags.String("target", "", "binary to replace (default: the running executable)")
	downgrade := flags.Bool("allow-downgrade", false, "allow installing an older version")
	channel := flags.String("channel", "stable", "release channel the manifest is bound to (sign)")
	validDays := flags.Int("valid-days", 90, "days the signed manifest may be applied (sign)")
	trustLocal := flags.Bool("trust-local-key", false, "allow verify/apply/rollback with a build that has no release key built in, trusting the --pubkey file")
	unbound := flags.Bool("allow-unbound-manifest", false, "accept a manifest signed before manifests named a product, channel and expiry")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	read := func(path string) (string, error) { b, err := os.ReadFile(path); return string(b), err }
	switch args[0] {
	case "keygen":
		pub, priv, err := update.GenerateKey()
		if err != nil {
			return err
		}
		fingerprint, _ := update.Fingerprint(pub)
		fmt.Printf("public key (distribute to servers):\n%s\n\nfingerprint (build it into releases with -ldflags \"-X nativesso/internal/update.TrustedKeyFingerprint=%s\"):\n%s\n\nprivate key (keep offline, never commit):\n%s\n", pub, fingerprint, fingerprint, priv)
	case "sign":
		if *binary == "" || *ver == "" || *keyFile == "" {
			return fmt.Errorf("--binary, --version and --key are required\n\n%s", updateUsage)
		}
		priv, err := read(*keyFile)
		if err != nil {
			return err
		}
		manifest, sig, err := update.SignWith(*binary, *ver, *goos, *goarch, priv, update.SignOptions{Channel: *channel, Valid: time.Duration(*validDays) * 24 * time.Hour})
		if err != nil {
			return err
		}
		if err = os.WriteFile(*binary+".manifest.json", manifest, 0o644); err != nil {
			return err
		}
		if err = os.WriteFile(*binary+".manifest.sig", sig, 0o644); err != nil {
			return err
		}
		fmt.Printf("wrote %s.manifest.json and %s.manifest.sig\n", *binary, *binary)
	case "verify", "apply":
		if *binary == "" || *pubFile == "" {
			return fmt.Errorf("--binary and --pubkey are required\n\n%s", updateUsage)
		}
		pub, err := read(*pubFile)
		if err != nil {
			return err
		}
		anchored, err := update.CheckTrustAnchor(pub)
		if err != nil {
			return err
		}
		if !anchored && !*trustLocal {
			return fmt.Errorf("this build has no release key built in, so it cannot tell a genuine release key from a planted one; use an official release build, or pass --trust-local-key after comparing the key's fingerprint with one you obtained out of band")
		}
		if !anchored {
			fingerprint, _ := update.Fingerprint(pub)
			fmt.Printf("note: this build has no release key built in, so it trusts the key you gave it (fingerprint %s). Compare it with the one you obtained out of band.\n", fingerprint)
		}
		manifest, err := os.ReadFile(*binary + ".manifest.json")
		if err != nil {
			return err
		}
		sig, err := os.ReadFile(*binary + ".manifest.sig")
		if err != nil {
			return err
		}
		m, err := update.Verify(*binary, manifest, sig, pub)
		if err != nil {
			return err
		}
		fmt.Printf("verified: version %s for %s/%s, sha256 %s\n", m.Version, m.OS, m.Arch, m.SHA256)
		if !m.Bound() && !*unbound {
			return fmt.Errorf("the manifest names no product, channel and expiry, so it could be an old or foreign one that is still correctly signed; ask for a newly signed manifest (or pass --allow-unbound-manifest if you trust this one)")
		}
		if args[0] == "verify" {
			return nil
		}
		path := *target
		if path == "" {
			if path, err = os.Executable(); err != nil {
				return err
			}
		}
		if err = update.Apply(*binary, m, version.String(), path, *downgrade); err != nil {
			return err
		}
		fmt.Printf("installed %s at %s (previous binary kept as %s.previous). Restart the nativesso services to use it.\n", m.Version, path, path)
		// Settings the new release needs, added with values that keep the installation as it was (best effort).
		if _, statErr := os.Stat(config.DefaultEnvFile); statErr == nil {
			if envErr := migrateEnvFile(config.DefaultEnvFile, true); envErr != nil {
				// The binary is already in place, so fail loudly: restarting the services without the new settings
				// could leave a role disabled.
				return fmt.Errorf("the new binary is installed, but %s could not be updated with the settings this release needs (%v); run `sudo nativesso migrate-env` before restarting the services", config.DefaultEnvFile, envErr)
			}
		}
	case "rollback":
		path := *target
		if path == "" {
			var err error
			if path, err = os.Executable(); err != nil {
				return err
			}
		}
		pub, readErr := read(*pubFile)
		if readErr != nil {
			return readErr
		}
		anchored, anchorErr := update.CheckTrustAnchor(pub)
		if anchorErr != nil {
			return anchorErr
		}
		if !anchored && !*trustLocal {
			return fmt.Errorf("this build has no release key built in; pass --trust-local-key to trust the --pubkey file")
		}
		if err := update.Rollback(path, pub, *unbound); err != nil {
			return err
		}
		fmt.Printf("restored the previous binary at %s. Restart the nativesso services.\n", path)
	default:
		return fmt.Errorf("unknown update command %q\n\n%s", args[0], updateUsage)
	}
	return nil
}
