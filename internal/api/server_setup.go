package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/morche/backend/internal/auth"
	"github.com/morche/backend/internal/database/sqlc"
	"github.com/morche/backend/internal/jobs"
	"github.com/morche/backend/internal/packages"
	"github.com/morche/backend/internal/software"
	"github.com/morche/backend/internal/sshpool"
	"github.com/morche/backend/internal/sysconf"
)

// Quick setup: what a new server usually needs (updates, automatic security
// updates, a firewall, fail2ban, a safer sshd, the clock, swap, its name),
// read in one look and done in one background job, step after step. Each
// step goes through the same code as its own page (the firewall's undo
// timer, the config history), so it can be checked and taken back there.

const setupKind = "server-setup"

// The order steps run in, whatever order they were asked in: the name and
// clock first, swap before the package manager needs memory, sshd last (the
// riskiest, and the firewall already lets SSH in by then).
var setupOrder = []string{"hostname", "clock", "swap", "upgrade", "auto_updates", "fail2ban", "firewall", "ssh"}

const (
	sshConfig = "/etc/ssh/sshd_config"
	sshDropIn = "/etc/ssh/sshd_config.d/00-morche.conf"
	swapFile  = "/swapfile"
	swapConf  = "/etc/sysctl.d/60-morche-swap.conf"
)

// ---- Types ----

type ServerSetup struct {
	Access         string           `json:"access" enum:"root,sudo,user" doc:"How Morche's login can act as root; most steps need root or sudo"`
	OS             SetupOS          `json:"os"`
	PackageManager string           `json:"package_manager" doc:"apt-get, dnf, yum, zypper, apk, pacman, or empty"`
	Init           string           `json:"init" enum:"systemd,openrc,none"`
	Container      string           `json:"container,omitempty" doc:"The server is a container (lxc, docker…): swap and some firewalls can't be set inside one"`
	Hostname       string           `json:"hostname"`
	Login          SetupLogin       `json:"login"`
	Updates        SetupUpdates     `json:"updates"`
	AutoUpdates    SetupAutoUpdates `json:"auto_updates"`
	Firewall       SetupFirewall    `json:"firewall"`
	Fail2ban       SetupFail2ban    `json:"fail2ban"`
	SSH            SetupSSHState    `json:"ssh"`
	Clock          SetupClock       `json:"clock"`
	Memory         SetupMemory      `json:"memory"`
	Docker         bool             `json:"docker" doc:"Docker is installed: published container ports go past ufw and firewalld"`
	Running        *Job             `json:"running,omitempty" doc:"A Quick setup job under way on this server"`
	CheckedAt      time.Time        `json:"checked_at"`
}

type SetupOS struct {
	ID      string `json:"id" example:"ubuntu"`
	Like    string `json:"like" example:"debian"`
	Name    string `json:"name" example:"Ubuntu 24.04.1 LTS"`
	Version string `json:"version" example:"24.04"`
}

type SetupLogin struct {
	User   string `json:"user" doc:"The user Morche signs in as"`
	Method string `json:"method" enum:"key,password" doc:"How Morche signs in"`
}

type SetupUpdates struct {
	Known          bool    `json:"known" doc:"The package manager could say without downloading anything"`
	Count          int     `json:"count" doc:"Packages with an update waiting, by the lists on the server"`
	Security       int     `json:"security" doc:"Of them, security updates (apt only)"`
	ListsAt        float64 `json:"lists_at,omitempty" doc:"When the package lists were last downloaded (Unix seconds); 0 = unknown"`
	RebootRequired bool    `json:"reboot_required"`
}

type SetupAutoUpdates struct {
	Supported bool   `json:"supported" doc:"Morche can turn them on here (apt, dnf)"`
	Tool      string `json:"tool,omitempty" doc:"What does it, when installed" example:"unattended-upgrades"`
	Enabled   bool   `json:"enabled"`
}

type SetupFirewall struct {
	Backend   string `json:"backend,omitempty" enum:"ufw,firewalld" doc:"Empty = none installed"`
	Active    bool   `json:"active"`
	Installer string `json:"installer,omitempty" doc:"What Quick setup would install" example:"ufw"`
}

type SetupFail2ban struct {
	Installed bool `json:"installed"`
	Running   bool `json:"running"`
	SSHJail   bool `json:"ssh_jail" doc:"The sshd jail is on"`
}

type SetupSSHState struct {
	Readable bool `json:"readable" doc:"sshd's settings could be read (needs root or sudo)"`
	Port     int  `json:"port,omitempty"`
	// As sshd -T prints them.
	PermitRootLogin   string `json:"permit_root_login,omitempty" example:"prohibit-password"`
	PasswordLogin     bool   `json:"password_login"`
	KbdInteractive    bool   `json:"kbd_interactive"`
	MaxAuthTries      int    `json:"max_auth_tries,omitempty"`
	X11Forwarding     bool   `json:"x11_forwarding"`
	ClientAlive       int    `json:"client_alive_interval"`
	LoginGraceSeconds int    `json:"login_grace_seconds"`
	EmptyPasswords    bool   `json:"empty_passwords" doc:"PermitEmptyPasswords"`
	DropIns           bool   `json:"drop_ins" doc:"sshd_config reads sshd_config.d"`
	Morche            bool   `json:"morche" doc:"Morche's own drop-in is there"`
}

type SetupClock struct {
	Timezone string `json:"timezone" example:"Etc/UTC"`
	NTP      bool   `json:"ntp" doc:"Time sync is on"`
	Synced   bool   `json:"synced"`
	CanNTP   bool   `json:"can_ntp" doc:"timedatectl can turn time sync on"`
}

type SetupMemory struct {
	Total     int64  `json:"total" doc:"RAM in bytes"`
	Swap      int64  `json:"swap" doc:"Swap in bytes"`
	DiskFree  int64  `json:"disk_free" doc:"Free bytes on /"`
	RootFS    string `json:"root_fs,omitempty" example:"ext4"`
	SwapFile  bool   `json:"swap_file" doc:"/swapfile is already there"`
	Suggested int    `json:"suggested_mb" doc:"A swap size that fits this server, in MB"`
}

type SetupPort struct {
	Port     int    `json:"port" minimum:"1" maximum:"65535" example:"443"`
	Protocol string `json:"protocol,omitempty" enum:"tcp,udp" default:"tcp"`
}

type SetupSSH struct {
	RootLogin      string `json:"root_login,omitempty" required:"false" enum:"no,prohibit-password" doc:"Leave out to keep what it is; prohibit-password = root only with a key"`
	PasswordLogin  *bool  `json:"password_login,omitempty" required:"false" doc:"false = keys only. Refused while Morche itself signs in with a password"`
	MaxAuthTries   int    `json:"max_auth_tries,omitempty" required:"false" minimum:"0" maximum:"10" doc:"0 = keep"`
	NoX11          bool   `json:"no_x11,omitempty" required:"false" doc:"Turn X11 forwarding off"`
	DropDead       bool   `json:"drop_dead,omitempty" required:"false" doc:"Close connections whose client stopped answering (ClientAlive 300 s × 2)"`
	LoginGraceTime int    `json:"login_grace_seconds,omitempty" required:"false" minimum:"0" maximum:"600" doc:"Seconds to finish signing in; 0 = keep"`
}

type ServerSetupBody struct {
	Steps         []string    `json:"steps" minItems:"1" maxItems:"8" enum:"hostname,clock,swap,upgrade,auto_updates,fail2ban,firewall,ssh" doc:"What to do; they run in a fixed order"`
	Hostname      string      `json:"hostname,omitempty" required:"false" maxLength:"253"`
	Timezone      string      `json:"timezone,omitempty" required:"false" maxLength:"64" doc:"clock: leave out to keep"`
	NTP           bool        `json:"ntp,omitempty" required:"false" doc:"clock: turn time sync on"`
	SwapMB        int         `json:"swap_mb,omitempty" required:"false" minimum:"0" maximum:"16384"`
	Swappiness    int         `json:"swappiness,omitempty" required:"false" minimum:"0" maximum:"100" doc:"0 = leave the kernel's"`
	UpgradeMode   string      `json:"upgrade_mode,omitempty" required:"false" enum:"all,security,full" default:"all"`
	FirewallPorts []SetupPort `json:"firewall_ports,omitempty" required:"false" maxItems:"20" doc:"Let these in too; SSH always is"`
	SSH           *SetupSSH   `json:"ssh,omitempty" required:"false"`
}

type SetupStepResult struct {
	Step    string `json:"step"`
	Status  string `json:"status" enum:"done,skipped,failed"`
	Message string `json:"message,omitempty"`
}

type ServerSetupResult struct {
	ServerID       string            `json:"server_id"`
	Steps          []SetupStepResult `json:"steps"`
	RebootRequired bool              `json:"reboot_required"`
}

type setupParams struct {
	ServerID  string          `json:"server_id"`
	Body      ServerSetupBody `json:"body"`
	ActorID   *uuid.UUID      `json:"actor_id,omitempty"`
	ActorName string          `json:"actor_name,omitempty"`
}

// ---- Handlers ----

func registerServerSetup(api huma.API, h *serverHandler) {
	tags := []string{"Quick setup"}

	huma.Register(api, huma.Operation{
		OperationID: "get-server-setup",
		Method:      http.MethodGet,
		Path:        "/servers/{id}/setup",
		Summary:     "What a server has of the usual setup",
		Description: "Updates, automatic updates, firewall, fail2ban, sshd's settings, the clock, swap and its name, read in one SSH round trip. Read-only.",
		Tags:        tags,
	}, func(ctx context.Context, in *ServerIDPath) (*struct{ Body ServerSetup }, error) {
		o, err := h.serverSetup(ctx, in.ID)
		if err != nil {
			return nil, err
		}
		return &struct{ Body ServerSetup }{*o}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "run-server-setup",
		Method:      http.MethodPost,
		Path:        "/servers/{id}/setup",
		Summary:     "Run Quick setup",
		Description: "Checked at once (root or sudo, what can't work here, an sshd change that would lock Morche out), then runs as a background job (kind `server-setup`), " +
			"one step after another; a step that fails doesn't stop the others. Its result lists each step. " +
			"The firewall and sshd steps wait for a fresh sign-in before they keep the change, and undo it otherwise. 409 while one runs or packages are being changed.",
		Tags:          tags,
		DefaultStatus: http.StatusAccepted,
	}, func(ctx context.Context, in *struct {
		ServerIDPath
		Body ServerSetupBody
	}) (*JobOutput, error) {
		return h.submitSetup(ctx, in.ID, in.Body)
	})
	h.jobs.Handle(setupKind, h.runSetup)

	configRestorers["ssh"] = func(context.Context, *serverHandler, string, *rootShell, []ConfigChangeFile) (configPlan, error) {
		return configPlan{Read: []string{sshConfig, sshDropIn}, Check: sshdCheck(nil), Apply: sshdReload, Undo: sshdReload, Risky: true, SignIn: true}, nil
	}
	configRestorers["swap"] = func(context.Context, *serverHandler, string, *rootShell, []ConfigChangeFile) (configPlan, error) {
		// A swap file Quick setup made goes once fstab no longer names it.
		apply := "grep -qs '^" + swapFile + "[[:space:]]' /etc/fstab || { swapoff " + swapFile + " 2>/dev/null; rm -f " + swapFile + "; }; sysctl --system >/dev/null 2>&1; true"
		return configPlan{Read: []string{"/etc/fstab", swapConf}, Apply: apply}, nil
	}

}

func init() {
	policies["get-server-setup"] = onServer(auth.Viewer)
	policies["run-server-setup"] = onServer(auth.Engineer)
	demoRefused["run-server-setup"] = true
}

// ---- Reading ----

const setupScript = `. /etc/os-release 2>/dev/null
echo "os_id ${ID:-}"
echo "os_like ${ID_LIKE:-}"
echo "os_name ${PRETTY_NAME:-}"
echo "os_version ${VERSION_ID:-}"
PM=
for p in apt-get dnf yum zypper apk pacman; do command -v "$p" >/dev/null 2>&1 && { PM=$p; break; }; done
echo "pm $PM"
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then echo "init systemd"
elif command -v rc-service >/dev/null 2>&1 && [ -d /run/openrc ]; then echo "init openrc"
else echo "init none"; fi
echo "hostname $(hostname 2>/dev/null || cat /etc/hostname 2>/dev/null)"
v=$(systemd-detect-virt -c 2>/dev/null); [ -n "$v" ] && [ "$v" != none ] && echo "container $v"
[ -f /.dockerenv ] && echo "container docker"
awk '/^MemTotal:/{printf "mem %.0f\n", $2*1024} /^SwapTotal:/{printf "swap %.0f\n", $2*1024}' /proc/meminfo 2>/dev/null
df -Pk / 2>/dev/null | awk 'NR==2{printf "disk_free %.0f\n", $4*1024}'
echo "rootfs $(stat -f -c %T / 2>/dev/null)"
[ -e /swapfile ] && echo "swapfile 1"
command -v docker >/dev/null 2>&1 && echo "docker 1"
case "$PM" in
apt-get)
  s=$(apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep '^Inst ')
  echo "updates $(printf '%s' "$s" | grep -c '^Inst ')"
  echo "security $(printf '%s' "$s" | grep -ci 'securi')"
  echo "lists $(find /var/lib/apt/lists -maxdepth 1 -type f -name '*_Packages*' -printf '%T@\n' 2>/dev/null | sort -n | tail -n1)"
  echo "auto_supported 1"
  dpkg-query -W -f='${db:Status-Abbrev}' unattended-upgrades 2>/dev/null | grep -q '^ii' && echo "auto_tool unattended-upgrades"
  AU=; eval "$(apt-config shell AU APT::Periodic::Unattended-Upgrade 2>/dev/null)"
  [ "${AU:-0}" != 0 ] && echo "auto_on 1"
  ;;
dnf|yum)
  echo "updates $($PM -q -C check-update 2>/dev/null | awk 'NF==3 && $1 ~ /\./ {n++} END {print n+0}')"
  if [ "$PM" = dnf ]; then
    echo "auto_supported 1"
    for u in dnf-automatic-install.timer dnf5-automatic.timer dnf-automatic.timer; do
      if [ -n "$(systemctl list-unit-files "$u" 2>/dev/null | grep "^$u")" ]; then
        echo "auto_tool $u"
        if systemctl is-enabled -q "$u" 2>/dev/null && { [ "$u" = dnf-automatic-install.timer ] || grep -Eq '^[[:space:]]*apply_updates[[:space:]]*=[[:space:]]*(yes|true|1)' /etc/dnf/automatic.conf 2>/dev/null; }; then echo "auto_on 1"; fi
        break
      fi
    done
  fi
  ;;
esac
[ -f /var/run/reboot-required ] && echo "reboot 1"
if command -v needs-restarting >/dev/null 2>&1; then needs-restarting -r >/dev/null 2>&1; [ $? -eq 1 ] && echo "reboot 1"; fi
if command -v ufw >/dev/null 2>&1; then
  echo "fw ufw"
  ufw status 2>/dev/null | head -n1 | grep -q 'Status: active' && echo "fw_on 1"
elif command -v firewall-cmd >/dev/null 2>&1; then
  echo "fw firewalld"
  [ "$(firewall-cmd --state 2>/dev/null)" = running ] && echo "fw_on 1"
fi
if command -v fail2ban-client >/dev/null 2>&1; then
  echo "f2b 1"
  if for p in /proc/[0-9]*; do tr '\0' ' ' < "$p/cmdline" 2>/dev/null; echo; done | grep -q fail2ban-server; then
    echo "f2b_on 1"
    fail2ban-client status sshd >/dev/null 2>&1 && echo "f2b_sshd 1"
  fi
fi
d=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)
if [ -x "$d" ] && o=$("$d" -T 2>/dev/null); then
  printf '%s\n' "$o" | grep -Ei '^(port|permitrootlogin|passwordauthentication|kbdinteractiveauthentication|maxauthtries|x11forwarding|clientaliveinterval|logingracetime|permitemptypasswords) ' | sed 's/^/sshd /'
fi
grep -Eiqs '^[[:space:]]*Include[[:space:]].*sshd_config\.d' /etc/ssh/sshd_config && echo "ssh_dropins 1"
[ -f /etc/ssh/sshd_config.d/00-morche.conf ] && echo "ssh_morche 1"
if command -v timedatectl >/dev/null 2>&1; then timedatectl show -p Timezone -p NTP -p NTPSynchronized -p CanNTP 2>/dev/null | sed 's/^/td /'; fi
[ -f /etc/timezone ] && echo "tzfile $(head -n1 /etc/timezone)"
echo "tzlink $(readlink /etc/localtime 2>/dev/null)"
exit 0
`

// parseSetup reads setupScript's output.
func parseSetup(out string) ServerSetup {
	var o ServerSetup
	o.Init = "none"
	var tzFile, tzLink string
	for _, line := range strings.Split(out, "\n") {
		k, v, _ := strings.Cut(strings.TrimRight(line, "\r"), " ")
		v = strings.TrimSpace(v)
		n, _ := strconv.ParseInt(v, 10, 64)
		switch k {
		case "os_id":
			o.OS.ID = v
		case "os_like":
			o.OS.Like = v
		case "os_name":
			o.OS.Name = v
		case "os_version":
			o.OS.Version = v
		case "pm":
			o.PackageManager = v
		case "init":
			o.Init = v
		case "hostname":
			o.Hostname = v
		case "container":
			o.Container = v
		case "mem":
			o.Memory.Total = n
		case "swap":
			o.Memory.Swap = n
		case "disk_free":
			o.Memory.DiskFree = n
		case "rootfs":
			if v != "UNKNOWN" {
				o.Memory.RootFS = v
			}
		case "swapfile":
			o.Memory.SwapFile = true
		case "docker":
			o.Docker = true
		case "updates":
			o.Updates.Known, o.Updates.Count = true, int(n)
		case "security":
			o.Updates.Security = int(n)
		case "lists":
			o.Updates.ListsAt, _ = strconv.ParseFloat(v, 64)
		case "reboot":
			o.Updates.RebootRequired = true
		case "auto_supported":
			o.AutoUpdates.Supported = true
		case "auto_tool":
			o.AutoUpdates.Tool = v
		case "auto_on":
			o.AutoUpdates.Enabled = true
		case "fw":
			o.Firewall.Backend = v
		case "fw_on":
			o.Firewall.Active = true
		case "f2b":
			o.Fail2ban.Installed = true
		case "f2b_on":
			o.Fail2ban.Running = true
		case "f2b_sshd":
			o.Fail2ban.SSHJail = true
		case "sshd":
			o.SSH.Readable = true
			key, val, _ := strings.Cut(v, " ")
			val = strings.ToLower(strings.TrimSpace(val))
			num, _ := strconv.Atoi(val)
			switch strings.ToLower(key) {
			case "port":
				if o.SSH.Port == 0 {
					o.SSH.Port = num
				}
			case "permitrootlogin":
				o.SSH.PermitRootLogin = val
			case "passwordauthentication":
				o.SSH.PasswordLogin = val == "yes"
			case "kbdinteractiveauthentication":
				o.SSH.KbdInteractive = val == "yes"
			case "maxauthtries":
				o.SSH.MaxAuthTries = num
			case "x11forwarding":
				o.SSH.X11Forwarding = val == "yes"
			case "clientaliveinterval":
				o.SSH.ClientAlive = num
			case "logingracetime":
				o.SSH.LoginGraceSeconds = num
			case "permitemptypasswords":
				o.SSH.EmptyPasswords = val == "yes"
			}
		case "ssh_dropins":
			o.SSH.DropIns = true
		case "ssh_morche":
			o.SSH.Morche = true
		case "td":
			key, val, _ := strings.Cut(v, "=")
			switch key {
			case "Timezone":
				o.Clock.Timezone = val
			case "NTP":
				o.Clock.NTP = val == "yes"
			case "NTPSynchronized":
				o.Clock.Synced = val == "yes"
			case "CanNTP":
				o.Clock.CanNTP = val == "yes"
			}
		case "tzfile":
			tzFile = v
		case "tzlink":
			tzLink = v
		}
	}
	if o.Clock.Timezone == "" {
		o.Clock.Timezone = tzFile
	}
	if _, z, ok := strings.Cut(tzLink, "zoneinfo/"); o.Clock.Timezone == "" && ok {
		o.Clock.Timezone = z
	}
	o.Firewall.Installer = fwPackage(o.PackageManager)
	if o.Firewall.Backend != "" {
		o.Firewall.Installer = ""
	}
	o.Memory.Suggested = suggestedSwapMB(o.Memory.Total, o.Memory.DiskFree)
	return o
}

// suggestedSwapMB: as much as the RAM up to 2 GB, half of it above, at most
// 8 GB, and never more than a quarter of the free disk.
func suggestedSwapMB(mem, free int64) int {
	mb := int(mem >> 20)
	switch {
	case mb == 0:
		mb = 1024
	case mb > 2048:
		mb = max(2048, mb/2)
	}
	mb = min(mb, 8192)
	if free > 0 {
		mb = min(mb, int(free>>20)/4)
	}
	// Round to 256 MB.
	return max(256, mb/256*256)
}

func (h *serverHandler) serverSetup(ctx context.Context, id string) (*ServerSetup, error) {
	var o ServerSetup
	err := h.withConn(ctx, id, func(c *sshpool.Conn) error {
		sh, err := h.rootShell(ctx, id, c)
		if err != nil {
			return err
		}
		out, err := sh.run(ctx, setupScript)
		if err != nil {
			return err
		}
		o = parseSetup(out)
		o.Access = sh.priv.access()
		return nil
	})
	if err != nil {
		return nil, toProblem(err)
	}
	s, err := h.get(ctx, id)
	if err != nil {
		return nil, err
	}
	if t, err := h.target(s); err == nil {
		o.Login = SetupLogin{User: t.User, Method: "password"}
		if t.PrivateKey != "" {
			o.Login.Method = "key"
		}
	}
	if j := h.runningSetup(ctx, id); j != nil {
		job := toJob(*j, false)
		o.Running = &job
	}
	o.CheckedAt = time.Now()
	return &o, nil
}

func (h *serverHandler) runningSetup(ctx context.Context, id string) *sqlc.Job {
	refs := placeRefs(id)
	if len(refs) == 0 {
		return nil
	}
	active := true
	list, err := h.jobs.List(ctx, sqlc.ListJobsParams{Ref: &refs[0], Active: &active, Lim: 200})
	if err != nil {
		return nil
	}
	for _, j := range list {
		if j.Kind == setupKind {
			return &j
		}
	}
	return nil
}

// ---- Starting ----

func (h *serverHandler) submitSetup(ctx context.Context, id string, b ServerSetupBody) (*JobOutput, error) {
	b.Steps = orderedSteps(b.Steps)
	if len(b.Steps) == 0 {
		return nil, fieldError("body.steps", "Pick at least one step", b.Steps)
	}
	if err := checkSetup(b); err != nil {
		return nil, err
	}
	s, err := h.get(ctx, id)
	if err != nil {
		return nil, err
	}
	t, err := h.target(s)
	if err != nil {
		return nil, internalError(err)
	}
	if err := checkSSHSafe(b.SSH, t.User, t.PrivateKey != ""); err != nil {
		return nil, err
	}
	err = h.withConn(ctx, id, func(c *sshpool.Conn) error {
		sh, err := h.rootShell(ctx, id, c)
		if err != nil {
			return err
		}
		if sh.priv == privUser {
			return huma.Error403Forbidden("Quick setup needs root or sudo on this server")
		}
		return nil
	})
	if err != nil {
		return nil, toProblem(err)
	}
	refs := placeRefs(id)
	active := true
	list, err := h.jobs.List(ctx, sqlc.ListJobsParams{Ref: &refs[0], Active: &active, Lim: 200})
	if err != nil {
		return nil, internalError(err)
	}
	for _, j := range list {
		switch {
		case j.Kind == setupKind:
			return nil, huma.Error409Conflict("Quick setup is already running on this server")
		case strings.HasPrefix(j.Kind, "package-"), strings.HasPrefix(j.Kind, "fail2ban-"), j.Kind == fwInstallKind:
			return nil, huma.Error409Conflict("Packages are being changed on this server: wait for that to end first")
		}
	}
	p := setupParams{ServerID: id, Body: b}
	if a := actorOf(ctx); a.id != nil {
		p.ActorID, p.ActorName = a.id, a.name
	}
	return submit(ctx, h.jobs, jobs.Spec{Kind: setupKind, Title: "Quick setup of " + s.Name, Params: p, Refs: refs})
}

func orderedSteps(in []string) []string {
	var out []string
	for _, s := range setupOrder {
		if slices.Contains(in, s) {
			out = append(out, s)
		}
	}
	return out
}

func checkSetup(b ServerSetupBody) error {
	has := func(s string) bool { return slices.Contains(b.Steps, s) }
	if has("hostname") && !sysconf.ValidHostname(b.Hostname) {
		return fieldError("body.hostname", "Use letters, digits, hyphens and dots; no spaces", b.Hostname)
	}
	if has("clock") {
		if b.Timezone == "" && !b.NTP {
			return fieldError("body.timezone", "Pick a time zone or turn time sync on", b.Timezone)
		}
		if b.Timezone != "" && !validTimezone(b.Timezone) {
			return fieldError("body.timezone", "Not a time zone name", b.Timezone)
		}
	}
	if has("swap") && b.SwapMB < 256 {
		return fieldError("body.swap_mb", "Give at least 256 MB", b.SwapMB)
	}
	if has("ssh") {
		o := b.SSH
		if o == nil || (o.RootLogin == "" && o.PasswordLogin == nil && o.MaxAuthTries == 0 && !o.NoX11 && !o.DropDead && o.LoginGraceTime == 0) {
			return fieldError("body.ssh", "Pick at least one SSH setting to change", nil)
		}
		if o.LoginGraceTime != 0 && o.LoginGraceTime < 10 {
			return fieldError("body.ssh.login_grace_seconds", "Give at least 10 seconds", o.LoginGraceTime)
		}
	}
	for i, p := range b.FirewallPorts {
		if p.Port < 1 || p.Port > 65535 {
			return fieldError(fmt.Sprintf("body.firewall_ports[%d].port", i), "A port is 1 to 65535", p.Port)
		}
	}
	return nil
}

// checkSSHSafe refuses sshd settings that would lock Morche itself out.
func checkSSHSafe(o *SetupSSH, user string, key bool) error {
	if o == nil {
		return nil
	}
	if o.PasswordLogin != nil && !*o.PasswordLogin && !key {
		return fieldError("body.ssh.password_login", "Morche signs in to this server with a password. Give it an SSH key first (Edit server), or keep password logins on.", false)
	}
	if user == "root" {
		switch {
		case o.RootLogin == "no":
			return fieldError("body.ssh.root_login", "Morche signs in as root, so root logins have to stay on. Sign it in as another user with sudo first.", o.RootLogin)
		case o.RootLogin == "prohibit-password" && !key:
			return fieldError("body.ssh.root_login", "Morche signs in as root with a password. Give it an SSH key first, or keep root's password logins.", o.RootLogin)
		}
	}
	return nil
}

// ---- Running ----

func (h *serverHandler) runSetup(ctx context.Context, t *jobs.Task) (any, error) {
	var p setupParams
	if err := t.Decode(&p); err != nil {
		return nil, err
	}
	// Config and firewall history name whoever started it.
	ctx = withActor(ctx, fwActor{id: p.ActorID, name: p.ActorName})
	steps := orderedSteps(p.Body.Steps)
	res := ServerSetupResult{ServerID: p.ServerID}
	// The page reads which steps are coming from this line.
	t.Logf("Steps: %s", strings.Join(steps, " "))
	failed := 0
	for i, step := range steps {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		title := setupTitles[step]
		t.Update(func(pr *jobs.Progress) {
			pr.Phase, pr.Current, pr.Items, pr.ItemsTotal, pr.Locked = title, "", i, len(steps), false
		})
		t.Logf("==> %s", title)
		r := h.setupStep(ctx, t, p, step)
		if r.Status == "reboot" {
			r.Status, res.RebootRequired = "done", true
		}
		if r.Status == "failed" {
			failed++
		}
		res.Steps = append(res.Steps, r)
		t.Logf("<== %s %s: %s", step, r.Status, r.Message)
	}
	t.Update(func(pr *jobs.Progress) { pr.Items, pr.Phase, pr.Current, pr.Locked = len(steps), "", "", false })
	if failed > 0 {
		return res, fmt.Errorf("%d of %d steps failed: open the task to see why", failed, len(steps))
	}
	return res, nil
}

var setupTitles = map[string]string{
	"hostname":     "Name",
	"clock":        "Time zone and time sync",
	"swap":         "Swap",
	"upgrade":      "Updates",
	"auto_updates": "Automatic security updates",
	"fail2ban":     "Fail2ban",
	"firewall":     "Firewall",
	"ssh":          "SSH",
}

func setupDone(step, msg string) SetupStepResult {
	return SetupStepResult{Step: step, Status: "done", Message: msg}
}

func setupSkip(step, msg string) SetupStepResult {
	return SetupStepResult{Step: step, Status: "skipped", Message: msg}
}

func setupFail(step string, err error) SetupStepResult {
	return SetupStepResult{Step: step, Status: "failed", Message: errorDetail(jobError(err))}
}

func (h *serverHandler) setupStep(ctx context.Context, t *jobs.Task, p setupParams, step string) SetupStepResult {
	b := p.Body
	id := p.ServerID
	facts, err := h.serverSetup(ctx, id)
	if err != nil {
		return setupFail(step, err)
	}
	switch step {
	case "hostname":
		if facts.Container == "docker" || facts.Container == "podman" {
			return setupSkip(step, "The container's runtime sets its name: change it in its compose file or run options")
		}
		if facts.Hostname == b.Hostname {
			return setupSkip(step, "It's already called "+b.Hostname)
		}
		if err := h.setHostname(ctx, id, HostnameBody{Hostname: b.Hostname, FixHosts: true}); err != nil {
			return setupFail(step, err)
		}
		return setupDone(step, "Renamed to "+b.Hostname)

	case "clock":
		cb := ClockBody{}
		if b.Timezone != "" && b.Timezone != facts.Clock.Timezone {
			cb.Timezone = b.Timezone
		}
		if b.NTP && !facts.Clock.NTP {
			if !facts.Clock.CanNTP {
				if cb.Timezone == "" {
					return setupFail(step, huma.Error422UnprocessableEntity("No time sync service is installed (chrony or systemd-timesyncd)"))
				}
			} else {
				on := true
				cb.NTP = &on
			}
		}
		if cb.Timezone == "" && cb.NTP == nil {
			return setupSkip(step, "Already as asked")
		}
		if err := h.setClock(ctx, id, cb); err != nil {
			return setupFail(step, err)
		}
		var what []string
		if cb.Timezone != "" {
			what = append(what, "time zone "+cb.Timezone)
		}
		if cb.NTP != nil {
			what = append(what, "time sync on")
		}
		return setupDone(step, "Set "+strings.Join(what, " and "))

	case "swap":
		switch {
		case facts.Container != "":
			return setupSkip(step, "Swap can't be added inside a container ("+facts.Container+")")
		case facts.Memory.Swap > 0:
			return setupSkip(step, "This server already has swap")
		case facts.Memory.SwapFile:
			return setupFail(step, huma.Error409Conflict(swapFile+" is already there but not in use: turn it on or remove it by hand"))
		case facts.Memory.DiskFree > 0 && int64(b.SwapMB)<<20 > facts.Memory.DiskFree-(1<<30):
			return setupFail(step, huma.Error422UnprocessableEntity(fmt.Sprintf("Not enough free disk for %d MB of swap (and 1 GB to spare)", b.SwapMB)))
		}
		t.Update(func(pr *jobs.Progress) { pr.Current, pr.Locked = "Writing the swap file", true })
		if err := h.addSwap(ctx, id, b.SwapMB, b.Swappiness, facts.Memory.RootFS); err != nil {
			return setupFail(step, err)
		}
		return setupDone(step, fmt.Sprintf("Added %d MB of swap", b.SwapMB))

	case "upgrade":
		mode := b.UpgradeMode
		if mode == "" {
			mode = packages.ModeAll
		}
		script, err := packages.ActionScript(packages.ActUpgradeAll, mode, nil, "")
		if err != nil {
			return setupFail(step, err)
		}
		reboot, err := h.setupPackages(ctx, t, id, script, packageUpgradeTimeout)
		if err != nil {
			return setupFail(step, err)
		}
		if reboot || facts.Updates.RebootRequired {
			return SetupStepResult{Step: step, Status: "reboot", Message: "Up to date; the server needs a restart to finish"}
		}
		return setupDone(step, "Up to date")

	case "auto_updates":
		if !facts.AutoUpdates.Supported {
			return setupSkip(step, "Morche can turn them on with apt or dnf only")
		}
		if facts.AutoUpdates.Enabled {
			return setupSkip(step, "Already on")
		}
		if facts.AutoUpdates.Tool == "" {
			if _, err := h.setupPackages(ctx, t, id, autoToolScript, packageTimeout); err != nil {
				return setupFail(step, err)
			}
		}
		if _, err := h.setupPackages(ctx, t, id, packages.AutoUpdatesScript(true), packageTimeout); err != nil {
			return setupFail(step, err)
		}
		return setupDone(step, "Security updates install by themselves every day")

	case "fail2ban":
		if facts.Fail2ban.Running && facts.Fail2ban.SSHJail {
			return setupSkip(step, "Already guarding SSH")
		}
		script, err := f2bInstallScript(hostFacts{pm: facts.PackageManager, init: facts.Init}, f2bPackageParams{ProtectSSH: true})
		if err != nil {
			return setupFail(step, err)
		}
		if _, err := h.setupPackages(ctx, t, id, script, packageTimeout); err != nil {
			return setupFail(step, err)
		}
		return setupDone(step, "Bans addresses that keep failing to sign in over SSH")

	case "firewall":
		return h.setupFirewall(ctx, t, id, facts, b.FirewallPorts)

	case "ssh":
		return h.setupSSH(ctx, id, facts, *b.SSH)
	}
	return setupFail(step, fmt.Errorf("unknown step %q", step))
}

// autoToolScript installs what makes automatic updates.
var autoToolScript = "set -e\n" + software.Lib() + `need_root
pkg_wait
case "$PM" in
apt) apt-get $APT_LOCK -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install unattended-upgrades ;;
dnf) dnf -y install dnf-automatic || dnf -y install dnf5-plugin-automatic ;;
*) echo "Automatic updates can't be set from Morche with $PM." >&2; exit 3 ;;
esac
`

// setupPackages runs a package-manager script, its lines into the task's
// log, and says whether the server wants a restart after it.
func (h *serverHandler) setupPackages(ctx context.Context, t *jobs.Task, id, script string, timeout time.Duration) (bool, error) {
	reboot := false
	err := h.withConn(ctx, id, func(c *sshpool.Conn) error {
		sh, err := h.pkgRoot(ctx, id, c)
		if err != nil {
			return err
		}
		t.Update(func(pr *jobs.Progress) { pr.Locked = true })
		defer t.Update(func(pr *jobs.Progress) { pr.Locked = false })
		var last string
		lines := &lineWriter{fn: func(l string) {
			last = l
			if strings.Contains(l, "needs a restart") || strings.Contains(l, "*** System restart required ***") {
				reboot = true
			}
			t.Logf("%s", l)
			t.Update(func(pr *jobs.Progress) { pr.Current = l })
		}}
		res, err := sh.execTo(ctx, script, timeout, lines)
		lines.flush()
		switch {
		case err != nil:
			return err
		case ctx.Err() != nil:
			return ctx.Err()
		case res.timedOut:
			return fmt.Errorf("It took longer than %d minutes, so Morche stopped waiting", int(timeout.Minutes()))
		case res.code == f2bStartFailed:
			return fmt.Errorf("It was installed but didn't start: %s", last)
		case res.code != 0:
			return fmt.Errorf("The package manager failed (exit %d): %s", res.code, last)
		}
		return nil
	})
	return reboot, err
}

func (h *serverHandler) setupFirewall(ctx context.Context, t *jobs.Task, id string, facts *ServerSetup, ports []SetupPort) SetupStepResult {
	const step = "firewall"
	if facts.Firewall.Backend == "" {
		if facts.Firewall.Installer == "" {
			return setupFail(step, huma.Error422UnprocessableEntity("No firewall Morche can install with this package manager"))
		}
		script, err := fwInstallScript(hostFacts{pm: facts.PackageManager, init: facts.Init}, f2bPackageParams{})
		if err != nil {
			return setupFail(step, err)
		}
		if _, err := h.setupPackages(ctx, t, id, script, packageTimeout); err != nil {
			return setupFail(step, err)
		}
	}
	var rules []FirewallRuleBody
	for _, p := range ports {
		proto := p.Protocol
		if proto == "" {
			proto = "tcp"
		}
		rules = append(rules, FirewallRuleBody{Action: "allow", Direction: "in", Protocol: proto, Port: strconv.Itoa(p.Port), Comment: "Quick setup"})
	}
	t.Update(func(pr *jobs.Progress) {
		pr.Current, pr.Locked = "Turning it on and checking Morche can still sign in", true
	})
	defer t.Update(func(pr *jobs.Progress) { pr.Locked = false })
	wasOn, added := false, 0
	_, err := h.fwChange(ctx, id, fwOptions{actor: actorOf(ctx)}, func(st *fwState) (fwPlan, error) {
		wasOn = st.o.Active
		if wasOn {
			p, n, _, err := st.planSet(rules)
			added = n
			return p, err
		}
		added = len(rules)
		return st.planEnable(FirewallEnableBody{Allow: rules})
	})
	if err != nil {
		return setupFail(step, err)
	}
	if !wasOn {
		// fwChange already signed in afresh; nobody is there to press Keep it.
		if _, err := h.firewallPending(ctx, id, fwKeepScript); err != nil {
			return setupFail(step, err)
		}
		msg := "On; only SSH gets in"
		if added > 0 {
			msg = fmt.Sprintf("On; SSH and %s get in", portList(ports))
		}
		return setupDone(step, msg)
	}
	if added == 0 {
		return setupSkip(step, "Already on")
	}
	return setupDone(step, "Already on; now lets "+portList(ports)+" in too")
}

func portList(ports []SetupPort) string {
	var out []string
	for _, p := range ports {
		s := strconv.Itoa(p.Port)
		if p.Protocol == "udp" {
			s += "/udp"
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

// ---- sshd ----

// sshdReload makes sshd read its config again; sessions open now stay.
const sshdReload = `if [ -d /run/systemd/system ]; then
  for u in ssh sshd; do if systemctl is-active -q "$u.service" 2>/dev/null; then systemctl reload "$u.service" || exit 1; fi; done
elif [ -d /run/openrc ] && command -v rc-service >/dev/null 2>&1; then rc-service sshd reload 2>/dev/null || rc-service sshd restart
else
  # No init to ask: signal the listening daemon (the oldest sshd), never a
  # session's own sshd.
  p=$(cat /run/sshd.pid 2>/dev/null || cat /var/run/sshd.pid 2>/dev/null || pgrep -o -x sshd 2>/dev/null)
  [ -n "$p" ] && kill -HUP "$p"
fi`

// sshdCheck tests the config and that each value set is the one sshd uses:
// an earlier line in sshd_config wins over the drop-in.
func sshdCheck(want map[string]string) string {
	s := `d=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)
"$d" -t || exit 1
`
	if len(want) == 0 {
		return s
	}
	s += `t=$("$d" -T 2>/dev/null) || exit 1
`
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		vals := want[k]
		if k == "permitrootlogin" && vals == "prohibit-password" {
			vals = "prohibit-password|without-password"
		}
		s += `printf '%s\n' "$t" | grep -Eqix '` + k + ` (` + vals + `)' || { echo "sshd doesn't take ` + k + ` from Morche's file: an earlier line in sshd_config sets it"; exit 1; }
`
	}
	return s
}

// sshSettings is what the drop-in should say, keyed by sshd's lower-case
// names, with how sshd -T prints the value.
func sshSettings(o SetupSSH) (lines [][2]string) {
	if o.RootLogin != "" {
		lines = append(lines, [2]string{"PermitRootLogin", o.RootLogin})
	}
	if o.PasswordLogin != nil {
		v := "no"
		if *o.PasswordLogin {
			v = "yes"
		}
		lines = append(lines, [2]string{"PasswordAuthentication", v})
		if v == "no" {
			lines = append(lines, [2]string{"KbdInteractiveAuthentication", "no"})
		}
	}
	if o.MaxAuthTries > 0 {
		lines = append(lines, [2]string{"MaxAuthTries", strconv.Itoa(o.MaxAuthTries)})
	}
	if o.NoX11 {
		lines = append(lines, [2]string{"X11Forwarding", "no"})
	}
	if o.DropDead {
		lines = append(lines, [2]string{"ClientAliveInterval", "300"}, [2]string{"ClientAliveCountMax", "2"})
	}
	if o.LoginGraceTime > 0 {
		lines = append(lines, [2]string{"LoginGraceTime", strconv.Itoa(o.LoginGraceTime)})
	}
	return lines
}

// sshDropInText merges the settings into Morche's drop-in as it is: lines
// it doesn't set stay, the ones it sets change in place or go at the end.
func sshDropInText(old string, set [][2]string) string {
	header := "# Written by Morche (Quick setup). sshd takes the first value it reads,\n# and this file comes before the others in sshd_config.d.\n"
	var out []string
	done := map[string]bool{}
	for _, l := range strings.Split(strings.TrimRight(old, "\n"), "\n") {
		f := strings.Fields(l)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		key := strings.ToLower(f[0])
		i := slices.IndexFunc(set, func(s [2]string) bool { return strings.ToLower(s[0]) == key })
		if i >= 0 {
			if !done[key] {
				out = append(out, set[i][0]+" "+set[i][1])
				done[key] = true
			}
			continue
		}
		out = append(out, strings.TrimSpace(l))
	}
	for _, s := range set {
		if !done[strings.ToLower(s[0])] {
			out = append(out, s[0]+" "+s[1])
		}
	}
	return header + strings.Join(out, "\n") + "\n"
}

func (h *serverHandler) setupSSH(ctx context.Context, id string, facts *ServerSetup, o SetupSSH) SetupStepResult {
	const step = "ssh"
	if !facts.SSH.Readable {
		return setupFail(step, huma.Error422UnprocessableEntity("sshd's settings couldn't be read on this server"))
	}
	set := sshSettings(o)
	want := map[string]string{}
	var said []string
	for _, s := range set {
		want[strings.ToLower(s[0])] = strings.ToLower(s[1])
	}
	if o.RootLogin == "no" {
		said = append(said, "no root login")
	} else if o.RootLogin != "" {
		said = append(said, "root with a key only")
	}
	if o.PasswordLogin != nil && !*o.PasswordLogin {
		said = append(said, "keys only")
	}
	if o.MaxAuthTries > 0 {
		said = append(said, fmt.Sprintf("%d tries", o.MaxAuthTries))
	}
	if o.NoX11 {
		said = append(said, "no X11")
	}
	if o.DropDead {
		said = append(said, "dead connections closed")
	}
	if o.LoginGraceTime > 0 {
		said = append(said, fmt.Sprintf("%d s to sign in", o.LoginGraceTime))
	}
	summary := "SSH: " + strings.Join(said, ", ")
	_, err := h.configChange(ctx, id, "", func(sh *rootShell) (configPlan, error) {
		files, _, err := readConfigFiles(ctx, sh, sshConfig, sshDropIn)
		if err != nil {
			return configPlan{}, err
		}
		main, ok := fileText(files, sshConfig)
		if !ok {
			return configPlan{}, huma.Error422UnprocessableEntity(sshConfig + " isn't there")
		}
		old, _ := fileText(files, sshDropIn)
		p := configPlan{
			Area: "ssh", Summary: summary,
			Read:   []string{sshConfig, sshDropIn},
			Writes: []configWrite{{Path: sshDropIn, Text: sshDropInText(old, set), Mode: "0644"}},
			Check:  sshdCheck(want),
			Apply:  sshdReload,
			Undo:   sshdReload,
			Risky:  true, SignIn: true,
		}
		if !facts.SSH.DropIns {
			// sshd reads Include where it stands, and the first value wins:
			// at the top, the drop-ins come before everything else.
			p.Writes = append(p.Writes, configWrite{Path: sshConfig, Text: "Include /etc/ssh/sshd_config.d/*.conf\n\n" + main})
		}
		return p, nil
	})
	if err != nil {
		return setupFail(step, err)
	}
	// configChange signed in afresh before answering; keep it.
	if err := h.keepConfig(ctx, id, "ssh"); err != nil {
		return setupFail(step, err)
	}
	return setupDone(step, strings.TrimPrefix(summary, "SSH: "))
}

func (h *serverHandler) keepConfig(ctx context.Context, id, area string) error {
	lock := configLock(id, area)
	lock.Lock()
	defer lock.Unlock()
	err := h.withConn(ctx, id, func(c *sshpool.Conn) error {
		sh, err := h.configRoot(ctx, id, c)
		if err != nil {
			return err
		}
		res, err := sh.exec(ctx, configKeepScript(area), configTimeout, 4<<10)
		if err != nil {
			return err
		}
		if res.code == 3 {
			h.settleConfig(ctx, id, area, "undone")
			return huma.Error409Conflict("Time ran out and the server undid the change")
		}
		h.settleConfig(ctx, id, area, "applied")
		return nil
	})
	return toProblem(err)
}

// ---- Swap ----

func swapScript(mb int, fs string) string {
	n := strconv.Itoa(mb)
	f := swapFile
	mk := "dd if=/dev/zero of=" + f + " bs=1M count=" + n + " status=none"
	if fs == "btrfs" {
		// btrfs swap files must not be copy-on-write, and need dd.
		return "{ touch " + f + " && chattr +C " + f + " 2>/dev/null; " + mk + "; } && chmod 600 " + f + " && mkswap " + f + " >/dev/null && swapon " + f
	}
	// fallocate is instant, but some filesystems refuse to swap on its
	// holes: then write the zeros.
	return "{ fallocate -l " + n + "M " + f + " 2>/dev/null || " + mk + "; } && chmod 600 " + f + " && mkswap " + f + " >/dev/null && " +
		"{ swapon " + f + " 2>/dev/null || { rm -f " + f + " && " + mk + " && chmod 600 " + f + " && mkswap " + f + " >/dev/null && swapon " + f + "; }; }"
}

func (h *serverHandler) addSwap(ctx context.Context, id string, mb, swappiness int, fs string) error {
	_, err := h.configChange(ctx, id, "", func(sh *rootShell) (configPlan, error) {
		files, _, err := readConfigFiles(ctx, sh, "/etc/fstab", swapConf)
		if err != nil {
			return configPlan{}, err
		}
		fstab, _ := fileText(files, "/etc/fstab")
		if fstab != "" && !strings.HasSuffix(fstab, "\n") {
			fstab += "\n"
		}
		p := configPlan{
			Area: "swap", Summary: fmt.Sprintf("Add %d MB of swap", mb),
			Read:   []string{"/etc/fstab", swapConf},
			Writes: []configWrite{{Path: "/etc/fstab", Text: fstab + swapFile + " none swap sw 0 0\n"}},
			Apply:  swapScript(mb, fs),
			Undo:   "swapoff " + swapFile + " 2>/dev/null; rm -f " + swapFile,
		}
		if swappiness > 0 {
			p.Writes = append(p.Writes, configWrite{Path: swapConf, Text: fmt.Sprintf("# Written by Morche (Quick setup)\nvm.swappiness = %d\n", swappiness)})
			p.Apply += " && sysctl -q -p " + swapConf
			p.Summary += fmt.Sprintf(", swappiness %d", swappiness)
		}
		return p, nil
	})
	return err
}
