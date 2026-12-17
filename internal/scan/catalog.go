package scan

// Levels of a finding.
const (
	Info = "info"
	Warn = "warn"
	Bad  = "bad"
)

// Rank orders levels: bad above warn above info.
func Rank(level string) int {
	switch level {
	case Bad:
		return 3
	case Warn:
		return 2
	case Info:
		return 1
	}
	return 0
}

// Kinds of subject a finding is about.
const (
	KindSession     = "session"
	KindFingerprint = "fingerprint"
	KindClient      = "client"
	KindServer      = "server"
	KindNet         = "network"
)

// Check describes one kind of finding.
type Check struct {
	Code  string `json:"code"`
	Level string `json:"level"`
	Title string `json:"title"`
	// Why says what the finding means and why it matters.
	Why string `json:"why"`
	// Fix says what to do about it.
	Fix string `json:"fix"`
	// Policy is set on checks that run only with a policy.
	Policy bool `json:"policy,omitempty"`
}

// Checks is every finding glyphscan can raise, worst first.
var Checks = []Check{
	{"denied-fingerprint", Bad, "Fingerprint the policy denies",
		"A client sent a ClientHello whose JA4 or JA3 the policy lists as denied: software that was seen in an incident, or that must not run here. The fingerprint names the TLS library and its settings, not the program, so it can be shared by harmless software too, but it was put on the list for a reason.",
		"Find the process on the client that opened the connections (by time and destination), and follow the response plan written for the entry in the policy.", true},
	{"weak-cipher-chosen", Bad, "Server picked a broken cipher suite",
		"The server answered with a suite that is broken or unauthenticated: NULL, export grade, anonymous, RC4, single DES or 3DES. Whatever crosses this connection can be read or changed by someone on the path.",
		"Turn these suites off on the server; for TLS 1.2 keep the ECDHE suites with AES-GCM or ChaCha20-Poly1305.", false},
	{"old-version-chosen", Bad, "Connection set up with an old protocol",
		"The server agreed to a protocol version older than the policy allows (TLS 1.2 without a policy). SSL 3.0, TLS 1.0 and TLS 1.1 have known attacks and no current cipher suites.",
		"Turn the old versions off on the server. If a client cannot speak anything newer, it is the client that needs replacing.", false},
	{"expired-certificate", Bad, "Certificate outside its validity",
		"The server presented a certificate that had expired, or was not yet valid, when the connection was made. Clients that connect anyway have stopped checking certificates, or were told to ignore errors, and accept any server that answers.",
		"Renew the certificate. Then find the clients that went ahead with it: they would accept an impostor just as well.", false},
	{"interception", Bad, "One name answered with certificates from different issuers",
		"Sessions to the same server name were answered with certificates signed by different issuers. A proxy that inspects TLS, malware with its own root, or a server in the middle produces this. An inspection proxy is legitimate where it is installed on purpose; anywhere else it is an attack.",
		"Look at the issuers: if one is the organisation's inspection CA, list it as expected; if not, find which path the odd sessions took and which root the clients trusted.", false},
	{"unknown-client", Warn, "Client software the policy does not know",
		"A JA4 that is not among the policy's clients. On a managed network every fingerprint should belong to software someone installed; a new one is a new program, a new version, or something nobody installed.",
		"Find the program on the hosts that sent it. If it belongs, add it to the policy with a name.", true},
	{"rare-fingerprint", Warn, "Fingerprint seen on one host only",
		"Software on a network tends to repeat: the same browsers and the same updaters on many hosts. A fingerprint seen on one host only, among many, is the odd one out: a tool, a script, or a program that came with something else.",
		"Look at what the host connected to with it and when. Name it in the policy if it belongs.", false},
	{"weak-ciphers-offered", Warn, "Client offers broken cipher suites",
		"The client lists suites that are broken or unauthenticated among those it would accept. A server or a middlebox can choose them, and old TLS libraries are recognisable by them.",
		"Update or configure the client's TLS library so that it only offers current suites.", false},
	{"old-client", Warn, "Client cannot speak a current protocol",
		"The best version the client offers is older than the policy allows. It is old software: an embedded device, an old runtime, or something written long ago and never updated.",
		"Update the software, or isolate the device and give it a proxy that speaks current TLS for it.", false},
	{"no-sni", Warn, "TLS without a server name",
		"The ClientHello does not name the server. Browsers and current libraries always send the name; connections without one go to an address picked in advance, which is how much malware and many scanners connect.",
		"Look at the destination and the fingerprint together: a known device talking to its vendor is usually fine, an unknown one talking to a bare address is not.", false},
	{"sni-ip-literal", Warn, "Server name is an IP address",
		"The server_name extension holds an IP address, which RFC 6066 does not allow. Software that does it builds its own TLS rather than using a browser's or the system's.",
		"Find the program; it is rarely an ordinary application.", false},
	{"beaconing", Warn, "Connections at a steady beat",
		"A client opened connections with the same fingerprint to the same server at nearly fixed intervals. Updaters and monitoring agents do this, and so does malware calling home for orders.",
		"Name the software that keeps the beat. If nobody installed it, treat the host as compromised until shown otherwise.", false},
	{"self-signed", Warn, "Self-signed certificate",
		"The server's certificate is signed by its own key. Nothing vouches for it, so a client that accepts it would accept a forged one as well; command-and-control servers often use them.",
		"Give the server a certificate from the organisation's or a public CA, or pin this one in the clients that use it.", false},
	{"cert-name-mismatch", Warn, "Certificate does not cover the name asked for",
		"The certificate does not list the server name the client asked for. A client that goes ahead with the connection does not check names, or the server answers for a name it should not.",
		"Fix the certificate or the name the clients use; then find out why the clients did not refuse it.", false},
	{"expiring-soon", Warn, "Certificate about to expire",
		"The server's certificate expires within the warning period of the policy (30 days without one).",
		"Renew it before clients start to fail.", false},
	{"odd-port", Warn, "TLS on an unexpected port",
		"A TLS session ran on a port that is not among the policy's TLS ports (the usual HTTPS and mail ports without a policy). Tunnels and backdoors often hide in TLS on a port nobody watches.",
		"Find out what listens on the port; add the port to the policy if it belongs.", false},
	{"no-forward-secrecy", Warn, "Session keys do not survive a key leak",
		"The server chose RSA key exchange. Anyone who records the traffic and later obtains the server's private key can decrypt every such session.",
		"Prefer ECDHE suites on the server, or move to TLS 1.3, where every suite keeps past sessions secret.", false},
	{"fingerprint-churn", Warn, "One host, many fingerprints",
		"A host sent five or more different JA4 fingerprints. A desktop with a few programs sends a handful; many more come from scanners, test tools or software that varies its TLS to avoid being recognised.",
		"Look at the fingerprints and the destinations: a scanner should be known and scheduled.", false},
	{"ech-in-use", Info, "Encrypted ClientHello",
		"The client used Encrypted Client Hello: the real server name and the inner hello are hidden, and the fingerprint is that of the outer hello only.",
		"Nothing to do; it means names cannot be checked for these sessions.", false},
	{"heartbeat-offered", Info, "Heartbeat extension offered",
		"The client offers the TLS heartbeat extension, the one Heartbleed abused. Current libraries do not send it; seeing it means an old library.",
		"Update the software that sends it.", false},
	{"tls-fallback", Info, "Client retried with a lower version",
		"The ClientHello carries TLS_FALLBACK_SCSV: the client failed with its best version and tried again with an older one. A middlebox that breaks the first attempt can force this.",
		"Look for a failed first attempt to the same server just before; if it repeats, find what on the path breaks it.", false},
	{"handshake-failed", Info, "Handshake did not complete",
		"The server answered with a fatal alert, or not at all, or the connection was reset before the ServerHello. A few are normal; many from one client are a scanner probing what servers accept.",
		"Look at the alert and the client: a wrong name, an unsupported version or a refused certificate are the usual causes.", false},
	{"malformed", Info, "Messages that could not be read",
		"TLS records or handshake messages whose lengths or contents do not add up, from a broken client, a fuzzer, or another protocol on a TLS port.",
		"Look at the hosts that sent them. Capture with a larger snap length if the frames were cut.", false},
}

// CheckFor returns the check with the code, or a zero Check.
func CheckFor(code string) Check {
	for _, c := range Checks {
		if c.Code == code {
			return c
		}
	}
	return Check{}
}
