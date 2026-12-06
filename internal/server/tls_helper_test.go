package server

import "crypto/tls"

func tlsConnState() tls.ConnectionState { return tls.ConnectionState{HandshakeComplete: true} }
