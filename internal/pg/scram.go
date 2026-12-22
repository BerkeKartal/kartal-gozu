package pg

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// scram signs in with SCRAM-SHA-256 (RFC 5802, RFC 7677), without channel
// binding. A password outside ASCII is taken as it is, in UTF-8: the
// normalization the RFC asks for (SASLprep) changes few of those people use.
type scram struct {
	password  string
	nonce     string
	bare      string
	signature []byte
	verified  bool
}

func newScram(password, nonce string) (*scram, error) {
	if nonce == "" {
		b := make([]byte, 18)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		nonce = base64.StdEncoding.EncodeToString(b)
	}
	// PostgreSQL takes the user's name from the start of the connection.
	return &scram{password: password, nonce: nonce, bare: "n=,r=" + nonce}, nil
}

func (s *scram) first() string { return "n,," + s.bare }

// final answers the server's challenge with the proof of the password.
func (s *scram) final(challenge string) (string, error) {
	fields := map[string]string{}
	for _, f := range strings.Split(challenge, ",") {
		if len(f) > 1 && f[1] == '=' {
			fields[f[:1]] = f[2:]
		}
	}
	nonce := fields["r"]
	if !strings.HasPrefix(nonce, s.nonce) || len(nonce) == len(s.nonce) {
		return "", errors.New("the server's answer to signing in is not to our question")
	}
	salt, err := base64.StdEncoding.DecodeString(fields["s"])
	if err != nil || len(salt) == 0 {
		return "", errBroken
	}
	n, err := strconv.Atoi(fields["i"])
	if err != nil || n < 1 {
		return "", errBroken
	}
	if n > maxIterations {
		return "", fmt.Errorf("the server asks for %d rounds of hashing to sign in; at most %d are done", n, maxIterations)
	}
	salted := pbkdf2([]byte(s.password), salt, n)
	clientKey := mac(salted, "Client Key")
	stored := sha256.Sum256(clientKey)
	withoutProof := "c=biws,r=" + nonce
	auth := s.bare + "," + challenge + "," + withoutProof
	proof := mac(stored[:], auth)
	for i := range proof {
		proof[i] ^= clientKey[i]
	}
	s.signature = mac(mac(salted, "Server Key"), auth)
	return withoutProof + ",p=" + base64.StdEncoding.EncodeToString(proof), nil
}

// verify checks that the server knows the password as well.
func (s *scram) verify(last string) error {
	v, ok := strings.CutPrefix(last, "v=")
	got, err := base64.StdEncoding.DecodeString(v)
	if !ok || err != nil || s.signature == nil || subtle.ConstantTimeCompare(got, s.signature) != 1 {
		return errors.New("the server did not prove that it knows the password: it may not be the one it says")
	}
	s.verified = true
	return nil
}

func mac(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

// pbkdf2 derives one block of SHA-256, all that SCRAM needs.
func pbkdf2(password, salt []byte, n int) []byte {
	m := hmac.New(sha256.New, password)
	m.Write(salt)
	m.Write(binary.BigEndian.AppendUint32(nil, 1))
	u := m.Sum(nil)
	out := append([]byte(nil), u...)
	for i := 1; i < n; i++ {
		m.Reset()
		m.Write(u)
		u = m.Sum(u[:0])
		for j := range out {
			out[j] ^= u[j]
		}
	}
	return out
}
