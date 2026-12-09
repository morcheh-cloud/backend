package api

import (
	"strings"
	"testing"
)

func TestParseSetup(t *testing.T) {
	out := `os_id ubuntu
os_like debian
os_name Ubuntu 24.04.1 LTS
os_version 24.04
pm apt-get
init systemd
hostname web-1
mem 2084569088
swap 0
disk_free 21474836480
rootfs ext4
updates 12
security 3
lists 1765000000.5
auto_supported 1
auto_tool unattended-upgrades
reboot 1
fw ufw
f2b 1
sshd port 22
sshd port 2222
sshd permitrootlogin without-password
sshd passwordauthentication yes
sshd maxauthtries 6
sshd x11forwarding yes
ssh_dropins 1
td Timezone=Etc/UTC
td NTP=yes
td NTPSynchronized=no
td CanNTP=yes
tzlink /usr/share/zoneinfo/Etc/UTC
`
	o := parseSetup(out)
	switch {
	case o.OS.ID != "ubuntu" || o.OS.Name != "Ubuntu 24.04.1 LTS" || o.PackageManager != "apt-get" || o.Init != "systemd":
		t.Fatalf("os: %+v", o)
	case !o.Updates.Known || o.Updates.Count != 12 || o.Updates.Security != 3 || !o.Updates.RebootRequired:
		t.Fatalf("updates: %+v", o.Updates)
	case !o.AutoUpdates.Supported || o.AutoUpdates.Tool != "unattended-upgrades" || o.AutoUpdates.Enabled:
		t.Fatalf("auto: %+v", o.AutoUpdates)
	case o.Firewall.Backend != "ufw" || o.Firewall.Active || o.Firewall.Installer != "":
		t.Fatalf("fw: %+v", o.Firewall)
	case !o.Fail2ban.Installed || o.Fail2ban.Running:
		t.Fatalf("f2b: %+v", o.Fail2ban)
	case !o.SSH.Readable || o.SSH.Port != 22 || o.SSH.PermitRootLogin != "without-password" || !o.SSH.PasswordLogin || o.SSH.MaxAuthTries != 6 || !o.SSH.DropIns:
		t.Fatalf("ssh: %+v", o.SSH)
	case o.Clock.Timezone != "Etc/UTC" || !o.Clock.NTP || o.Clock.Synced:
		t.Fatalf("clock: %+v", o.Clock)
	case o.Memory.Total != 2084569088 || o.Memory.Swap != 0 || o.Memory.Suggested != 1792:
		t.Fatalf("memory: %+v", o.Memory)
	}

	o = parseSetup("pm dnf\ntzlink ../usr/share/zoneinfo/Asia/Tehran\n")
	if o.Firewall.Installer != "firewalld" || o.Clock.Timezone != "Asia/Tehran" || o.Updates.Known {
		t.Fatalf("fallbacks: %+v", o)
	}
}

func TestSuggestedSwap(t *testing.T) {
	gb := int64(1) << 30
	for _, c := range []struct {
		mem, free int64
		want      int
	}{
		{1 * gb, 50 * gb, 1024},
		{4 * gb, 50 * gb, 2048},
		{32 * gb, 500 * gb, 8192},
		{4 * gb, 4 * gb, 1024},
		{512 << 20, 0, 512},
	} {
		if got := suggestedSwapMB(c.mem, c.free); got != c.want {
			t.Errorf("suggestedSwapMB(%d, %d) = %d, want %d", c.mem, c.free, got, c.want)
		}
	}
}

func TestSSHDropIn(t *testing.T) {
	off := false
	set := sshSettings(SetupSSH{RootLogin: "no", PasswordLogin: &off, MaxAuthTries: 3})
	text := sshDropInText("", set)
	for _, want := range []string{"PermitRootLogin no\n", "PasswordAuthentication no\n", "KbdInteractiveAuthentication no\n", "MaxAuthTries 3\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	// A second run changes lines in place and keeps the others.
	again := sshDropInText(text+"Banner /etc/issue.net\n", sshSettings(SetupSSH{RootLogin: "prohibit-password", NoX11: true}))
	if strings.Count(again, "PermitRootLogin") != 1 || !strings.Contains(again, "PermitRootLogin prohibit-password") ||
		!strings.Contains(again, "MaxAuthTries 3") || !strings.Contains(again, "Banner /etc/issue.net") || !strings.Contains(again, "X11Forwarding no") {
		t.Errorf("merge:\n%s", again)
	}
	check := sshdCheck(map[string]string{"permitrootlogin": "prohibit-password", "maxauthtries": "3"})
	if !strings.Contains(check, "'permitrootlogin (prohibit-password|without-password)'") || !strings.Contains(check, "'maxauthtries (3)'") {
		t.Errorf("check:\n%s", check)
	}
}

func TestSSHSafe(t *testing.T) {
	off := false
	if checkSSHSafe(&SetupSSH{PasswordLogin: &off}, "ops", false) == nil {
		t.Error("keys only while Morche uses a password")
	}
	if checkSSHSafe(&SetupSSH{PasswordLogin: &off}, "ops", true) != nil {
		t.Error("keys only with a key")
	}
	if checkSSHSafe(&SetupSSH{RootLogin: "no"}, "root", true) == nil {
		t.Error("no root while Morche is root")
	}
	if checkSSHSafe(&SetupSSH{RootLogin: "prohibit-password"}, "root", false) == nil {
		t.Error("root by key while Morche uses root's password")
	}
	if checkSSHSafe(&SetupSSH{RootLogin: "no"}, "ops", false) != nil {
		t.Error("no root for another user")
	}
}

func TestOrderedSteps(t *testing.T) {
	got := strings.Join(orderedSteps([]string{"ssh", "upgrade", "nope", "hostname", "firewall"}), ",")
	if got != "hostname,upgrade,firewall,ssh" {
		t.Fatal(got)
	}
}
