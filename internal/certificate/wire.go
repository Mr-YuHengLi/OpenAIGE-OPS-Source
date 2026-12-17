package certificate

// No account secret, site private key, approval token, filesystem path or URL
// is part of the wire format. Both processes authenticate the opposite PID and
// UID on their end of the dedicated socket before sending or accepting a line.
const WireVersion = 1

type Grant struct{ Site, Domain string }
type Command struct {
	Version int
	Action  string
	Grant
	CSR []byte
}
type Report struct {
	Version int
	Allowed []Grant
	DER     [][]byte
}
