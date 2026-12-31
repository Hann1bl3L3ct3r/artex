package verify

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
)

// The SMB library reads what the server sends in a goroutine of its own, and
// it indexes a message before it has looked at its length. A server that
// answers with a short or inconsistent message makes that goroutine panic. No
// caller can recover a panic in another goroutine: it ends the whole process,
// and with it every task that is running. The server at the other end is the
// target of a test. It may be a decoy, or simply broken.
//
// smbGuard stands between the two. It reads each message itself and hands the
// library only one whose framing it has checked. After the answer that ends the
// session setup it hands on nothing more: the oracle needs nothing more, and
// what a server may send on an established session (signed, encrypted or
// chained messages) is a far larger thing to check than the two exchanges
// before it.
//
// The guard also keeps the status of that last answer. The oracle reads the
// verdict of the server from there, so it does not depend on how the library
// decodes the body of an error.

const (
	// maxSMBFrame bounds one message. A negotiate or session-setup answer is a
	// few hundred bytes; the library alone would allocate up to 16 MB on the
	// server's word.
	maxSMBFrame = 1 << 16
	// maxSMBFrames bounds the messages of one login. A login takes three, and a
	// server may put interim answers between them.
	maxSMBFrames = 16

	smbHeaderSize = 64

	smbCommandNegotiate    = 0
	smbCommandSessionSetup = 1

	// smbFlagResponse marks a message the server sends.
	smbFlagResponse = 0x00000001

	// Session flags of an accepted session setup.
	smbSessionGuest = 0x0001
	smbSessionNull  = 0x0002
)

var (
	smb2Magic = []byte{0xFE, 'S', 'M', 'B'}
	smb1Magic = []byte{0xFF, 'S', 'M', 'B'}
)

// smbSetup is what the guard saw of one session setup.
type smbSetup struct {
	// fault is why the guard stopped reading, when a message failed a check.
	fault error
	// ended says the server gave the answer that ends the session setup, and
	// status is the NTSTATUS of that answer.
	ended  bool
	status uint32
	// challenged says the server had asked for the credential before it gave
	// that answer. An answer that comes earlier is not about the credential.
	challenged bool
	// flags are the session flags of an accepted session setup.
	flags uint16
}

type smbGuard struct {
	net.Conn

	// pending is the rest of a checked message the library has not read yet,
	// and frames counts the messages read. Only the library's reader uses them.
	pending []byte
	frames  int

	closed    chan struct{}
	closeOnce sync.Once

	mu    sync.Mutex
	setup smbSetup
}

func newSMBGuard(conn net.Conn) *smbGuard {
	return &smbGuard{Conn: conn, closed: make(chan struct{})}
}

// seen returns what the guard saw so far.
func (g *smbGuard) seen() smbSetup {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.setup
}

// Read hands the library the bytes of checked messages only. Once the answer
// that ends the session setup has been handed on, it waits for Close.
func (g *smbGuard) Read(p []byte) (int, error) {
	if len(g.pending) == 0 {
		state := g.seen()
		if state.fault != nil {
			return 0, state.fault
		}
		if state.ended {
			<-g.closed
			return 0, net.ErrClosed
		}
		frame, err := g.readFrame()
		if err != nil {
			return 0, err
		}
		g.pending = frame
	}
	n := copy(p, g.pending)
	g.pending = g.pending[n:]
	return n, nil
}

// Close ends the connection and releases a reader that waits in Read.
func (g *smbGuard) Close() error {
	g.closeOnce.Do(func() { close(g.closed) })
	return g.Conn.Close()
}

// reject records why a message was not handed on.
func (g *smbGuard) reject(format string, args ...any) error {
	err := fmt.Errorf(format, args...)
	g.mu.Lock()
	if g.setup.fault == nil {
		g.setup.fault = err
	}
	g.mu.Unlock()
	return err
}

// readFrame reads one message with its four-byte length prefix and checks the
// parts of it the library reads without checking: that the header is whole,
// that the message is the only one in the frame, and that it answers one of the
// two requests a login sends.
func (g *smbGuard) readFrame() ([]byte, error) {
	var prefix [4]byte
	if _, err := io.ReadFull(g.Conn, prefix[:]); err != nil {
		return nil, err
	}
	if prefix[0] != 0 {
		return nil, g.reject("the service did not answer like an SMB server")
	}
	size := int(prefix[1])<<16 | int(prefix[2])<<8 | int(prefix[3])
	if size < smbHeaderSize || size > maxSMBFrame {
		return nil, g.reject("the server sent an SMB message of %d bytes, which no answer to a login is", size)
	}
	g.frames++
	if g.frames > maxSMBFrames {
		return nil, g.reject("the server sent more than %d messages during one login", maxSMBFrames)
	}
	frame := make([]byte, len(prefix)+size)
	copy(frame, prefix[:])
	if _, err := io.ReadFull(g.Conn, frame[len(prefix):]); err != nil {
		return nil, err
	}
	msg := frame[len(prefix):]
	switch {
	case bytes.Equal(msg[:4], smb1Magic):
		return nil, g.reject("the server answered in SMB1; the verifier speaks SMB2 and later")
	case !bytes.Equal(msg[:4], smb2Magic):
		return nil, g.reject("the server sent a message that is not plain SMB2")
	}
	le := binary.LittleEndian
	if le.Uint16(msg[4:6]) != smbHeaderSize {
		return nil, g.reject("the server sent an SMB2 header of the wrong size")
	}
	if le.Uint32(msg[16:20])&smbFlagResponse == 0 {
		return nil, g.reject("the server sent a request where an answer was due")
	}
	if le.Uint32(msg[20:24]) != 0 {
		return nil, g.reject("the server chained several messages in one answer, which no answer to a login is")
	}
	status := le.Uint32(msg[8:12])
	switch command := le.Uint16(msg[12:14]); command {
	case smbCommandNegotiate:
	case smbCommandSessionSetup:
		g.noteSetupAnswer(status, msg)
	default:
		return nil, g.reject("the server answered SMB2 command %d, which the verifier did not send", command)
	}
	return frame, nil
}

// noteSetupAnswer records an answer to a session setup. A request for more, or
// an interim answer, does not end the exchange; any other status does.
func (g *smbGuard) noteSetupAnswer(status uint32, msg []byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch status {
	case ntStatusMoreProcessingRequired:
		g.setup.challenged = true
		return
	case ntStatusPending:
		return
	}
	g.setup.ended, g.setup.status = true, status
	if status == ntStatusSuccess && len(msg) >= smbHeaderSize+4 {
		g.setup.flags = binary.LittleEndian.Uint16(msg[smbHeaderSize+2 : smbHeaderSize+4])
	}
}
