package saml

import (
	"encoding/pem"
	"os/exec"
)

func lookPath(name string) (string, error) { return exec.LookPath(name) }
func pemCert(der []byte) []byte            { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}) }
func run(bin string, args ...string) (string, error) {
	out, err := exec.Command(bin, args...).CombinedOutput()
	return string(out), err
}
