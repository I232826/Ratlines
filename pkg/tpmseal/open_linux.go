package tpmseal

import (
	"net"
	"os"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

// Open opens the machine's TPM. RATLINES_TPM_SOCKET names a TPM emulator's
// socket instead (tests).
func Open() (transport.TPMCloser, error) {
	if p := os.Getenv("RATLINES_TPM_SOCKET"); p != "" {
		c, err := net.Dial("unix", p)
		if err != nil {
			return nil, err
		}
		return transport.FromReadWriteCloser(c), nil
	}
	return linuxtpm.Open("/dev/tpmrm0")
}
