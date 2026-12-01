// Package vsphere talks to VMware vSphere (a vCenter Server, or a single ESXi
// host) through its SOAP API with a user and a password. Nothing is installed
// on the platform: Morche keeps the address and the login, and one session per
// connection is reused until it expires.
package vsphere

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/vmware/govmomi/fault"
	"github.com/vmware/govmomi/session"
	"github.com/vmware/govmomi/task"
	"github.com/vmware/govmomi/vim25"
	"github.com/vmware/govmomi/vim25/soap"
	"github.com/vmware/govmomi/vim25/types"
)

// Config is how to reach vSphere.
type Config struct {
	// URL is the base address, like https://vcenter.example.com.
	URL string
	// Username like administrator@vsphere.local, or root on an ESXi host.
	Username, Password string
	// TLS is the certificate check (a pinned fingerprint, or none).
	TLS *tls.Config
	// Dial opens connections (it refuses private addresses unless allowed,
	// or goes through a tunnel).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Timeout for one request; 0 = 30 s.
	Timeout time.Duration
}

// Client holds one logged-in session, made on first use and made again when
// vSphere forgets it (sessions expire after 30 idle minutes by default).
type Client struct {
	cfg Config

	mu sync.Mutex
	vc *vim25.Client
}

func New(cfg Config) *Client { return &Client{cfg: cfg} }

// AuthError: the user name or password was refused.
type AuthError struct{ Message string }

func (e *AuthError) Error() string {
	if e.Message != "" {
		return "vSphere refused the login: " + e.Message
	}
	return "vSphere refused the user name or password"
}

// PermissionError: the login works but lacks a privilege.
type PermissionError struct{ Privilege string }

func (e *PermissionError) Error() string {
	if e.Privilege != "" {
		return "the user lacks the privilege " + e.Privilege
	}
	return "the user isn't allowed to do that"
}

// NotVSphereError: something answered, but not vSphere.
type NotVSphereError struct{ Detail string }

func (e *NotVSphereError) Error() string {
	return "this address doesn't answer like vCenter or ESXi (" + e.Detail + ")"
}

// APIError is a refusal vSphere explained (a fault).
type APIError struct{ Message string }

func (e *APIError) Error() string { return e.Message }

// MissingError: the machine, snapshot or object doesn't exist (any more).
type MissingError struct{ What string }

func (e *MissingError) Error() string { return e.What + " not found" }

func (c *Client) soapURL() (*url.URL, error) {
	u, err := soap.ParseURL(c.cfg.URL)
	if err != nil || u == nil {
		return nil, errors.New("bad address")
	}
	return u, nil
}

// connect logs in when there is no session yet.
func (c *Client) connect(ctx context.Context) (*vim25.Client, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.vc != nil {
		return c.vc, nil
	}
	u, err := c.soapURL()
	if err != nil {
		return nil, err
	}
	sc := soap.NewClient(u, false)
	t := sc.DefaultTransport()
	// Only the saved address, through Morche's own dialer and TLS check:
	// govmomi's TLS dialer would go around both.
	t.Proxy = nil
	t.DialContext = c.cfg.Dial
	t.DialTLSContext = nil
	t.TLSClientConfig = c.cfg.TLS
	if t.TLSClientConfig == nil {
		t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	t.TLSHandshakeTimeout = 10 * time.Second
	t.MaxIdleConnsPerHost = 4
	timeout := c.cfg.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	sc.Timeout = timeout
	vc, err := vim25.NewClient(ctx, sc)
	if err != nil {
		if isNetOrTLS(err) {
			return nil, err
		}
		return nil, &NotVSphereError{Detail: short(err)}
	}
	if err := session.NewManager(vc).Login(ctx, url.UserPassword(c.cfg.Username, c.cfg.Password)); err != nil {
		return nil, translate(err)
	}
	c.vc = vc
	return vc, nil
}

// Do runs fn with a logged-in client; when vSphere has forgotten the
// session it logs in again and tries once more.
func (c *Client) Do(ctx context.Context, fn func(vc *vim25.Client) error) error {
	vc, err := c.connect(ctx)
	if err != nil {
		return err
	}
	err = fn(vc)
	if err == nil || !notAuthenticated(err) {
		return translate(err)
	}
	c.drop(vc)
	if vc, err = c.connect(ctx); err != nil {
		return err
	}
	return translate(fn(vc))
}

func (c *Client) drop(vc *vim25.Client) {
	c.mu.Lock()
	if c.vc == vc {
		c.vc = nil
	}
	c.mu.Unlock()
}

// Close logs the session out.
func (c *Client) Close() {
	c.mu.Lock()
	vc := c.vc
	c.vc = nil
	c.mu.Unlock()
	if vc == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = session.NewManager(vc).Logout(ctx)
}

func notAuthenticated(err error) bool {
	return fault.Is(err, &types.NotAuthenticated{})
}

// translate turns vSphere faults into this package's errors.
func translate(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.As(err, new(*AuthError)), errors.As(err, new(*PermissionError)),
		errors.As(err, new(*MissingError)), errors.As(err, new(*APIError)):
		return err
	}
	var login *types.InvalidLogin
	if _, ok := fault.As(err, &login); ok {
		return &AuthError{}
	}
	var perm *types.NoPermission
	if _, ok := fault.As(err, &perm); ok {
		return &PermissionError{Privilege: perm.PrivilegeId}
	}
	var missing *types.ManagedObjectNotFound
	if _, ok := fault.As(err, &missing); ok {
		return &MissingError{What: "The object"}
	}
	if notAuthenticated(err) {
		return &AuthError{Message: "the session ended"}
	}
	if soap.IsSoapFault(err) || soap.IsVimFault(err) || isTaskError(err) {
		if m := knownFault(err); m != "" {
			return &APIError{Message: m}
		}
		return &APIError{Message: faultMessage(err)}
	}
	return err
}

func isTaskError(err error) bool {
	var te task.Error
	return errors.As(err, &te)
}

// knownFault words the faults people meet most in plain terms.
func knownFault(err error) string {
	var power *types.InvalidPowerState
	if _, ok := fault.As(err, &power); ok {
		switch power.ExistingState {
		case types.VirtualMachinePowerStatePoweredOff:
			return "The machine is powered off"
		case types.VirtualMachinePowerStatePoweredOn:
			return "The machine is already running"
		case types.VirtualMachinePowerStateSuspended:
			return "The machine is suspended: start it first"
		}
		return "The machine's power state doesn't allow that now"
	}
	var tools *types.ToolsUnavailable
	if _, ok := fault.As(err, &tools); ok {
		return "VMware Tools isn't running in the guest, so it can't be asked: power it off or reset it instead"
	}
	var busy *types.TaskInProgress
	if _, ok := fault.As(err, &busy); ok {
		return "Another task is running on the machine: try again when it's done"
	}
	var space *types.InsufficientResourcesFault
	if _, ok := fault.As(err, &space); ok {
		return "The host or cluster hasn't the resources for that"
	}
	return ""
}

// faultMessage is the readable part of a fault.
func faultMessage(err error) string {
	var te task.Error
	if errors.As(err, &te) && te.LocalizedMethodFault != nil && te.LocalizedMethodFault.LocalizedMessage != "" {
		return te.LocalizedMethodFault.LocalizedMessage
	}
	if soap.IsSoapFault(err) {
		if f := soap.ToSoapFault(err); f != nil && f.String != "" {
			return f.String
		}
	}
	msg := err.Error()
	msg = strings.TrimPrefix(msg, "ServerFaultCode: ")
	// A fault without a message shows as its Go type: say its name in words.
	if strings.HasPrefix(msg, "*types.") {
		msg = words(strings.TrimPrefix(msg, "*types."))
	}
	return msg
}

func isNetOrTLS(err error) bool {
	var ne net.Error
	var cert *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	low := strings.ToLower(err.Error())
	return errors.As(err, &ne) || errors.As(err, &cert) || errors.As(err, &unknown) || errors.As(err, &host) ||
		errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, context.DeadlineExceeded) ||
		strings.Contains(low, "x509:") || strings.Contains(low, "tls:") || strings.Contains(low, "fingerprint")
}

func short(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	s := err.Error()
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

// FingerprintError is how a pinned certificate that changed shows up; the
// TLS check comes from the proxmox package and says "fingerprint".
func isFingerprint(err error) bool {
	return strings.Contains(strings.ToLower(err.Error()), "fingerprint changed")
}

// Classify sorts an error into a connection status and a short message.
func Classify(err error) (string, string) {
	if err == nil {
		return "online", ""
	}
	var auth *AuthError
	var perm *PermissionError
	var notVS *NotVSphereError
	var api *APIError
	var cert *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	switch {
	case errors.As(err, &auth):
		return "auth_failed", auth.Error()
	case errors.As(err, &perm):
		return "auth_failed", perm.Error()
	case isFingerprint(err):
		return "tls_error", short(err)
	case errors.As(err, &cert), errors.As(err, &unknown), errors.As(err, &host):
		return "tls_error", "the certificate isn't trusted: pin its fingerprint, or skip the check"
	case errors.As(err, &notVS):
		return "error", notVS.Error()
	case errors.As(err, &api):
		return "error", api.Error()
	}
	msg := short(err)
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "x509:") || strings.Contains(low, "tls:") ||
		strings.Contains(low, "server gave http response to https client"):
		return "tls_error", msg
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, context.DeadlineExceeded):
		return "unreachable", msg
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return "unreachable", msg
	}
	return "error", msg
}

// IsMissing says the object asked for doesn't exist.
func IsMissing(err error) bool {
	var m *MissingError
	return errors.As(err, &m)
}

// refOf builds a managed object reference; ids are numbers (vm-123 → 123).
func refOf(kind, prefix string, id int) types.ManagedObjectReference {
	return types.ManagedObjectReference{Type: kind, Value: fmt.Sprintf("%s-%d", prefix, id)}
}

// IDOf is the number in a reference's value (vm-123 → 123), 0 when none.
func IDOf(value string) int {
	i := strings.LastIndexByte(value, '-')
	if i < 0 {
		return 0
	}
	n := 0
	for _, r := range value[i+1:] {
		if r < '0' || r > '9' {
			return 0
		}
		n = n*10 + int(r-'0')
		if n > 1<<30 {
			return 0
		}
	}
	return n
}

// Owns says the error came from this package (or vSphere itself), so its
// Classify knows it best.
func Owns(err error) bool {
	if err == nil {
		return false
	}
	return errors.As(err, new(*AuthError)) || errors.As(err, new(*PermissionError)) ||
		errors.As(err, new(*NotVSphereError)) || errors.As(err, new(*APIError)) ||
		errors.As(err, new(*MissingError))
}

// words turns InvalidDatastorePath into "Invalid datastore path".
func words(name string) string {
	var b strings.Builder
	for i, r := range name {
		if i > 0 && r >= 'A' && r <= 'Z' {
			b.WriteByte(' ')
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return b.String()
}
