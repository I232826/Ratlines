//go:build !linux

package tpmseal

import (
	"errors"

	"github.com/google/go-tpm/tpm2/transport"
)

// Open opens the machine's TPM.
func Open() (transport.TPMCloser, error) { return nil, errors.New("no TPM here") }
